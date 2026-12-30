//! Connexion au compte Google dans une fenêtre WebView2, pour l'association par compte.
//!
//! La fenêtre tourne dans un processus fils (`rcstalk.exe --connexion-google`) : sa boucle
//! d'événements (tao) ne peut pas cohabiter avec celle de Slint. Le fils écrit en JSON sur
//! sa sortie standard (un tube, jamais un fichier) les cookies de messages.google.com et
//! l'identité du navigateur qui les a obtenus, puis s'arrête.
//!
//! WebView2 garde son profil (dossier `%LOCALAPPDATA%\RCSTalk\WebView2`) : les cookies de
//! Google ne valent que quelques heures, et seul le navigateur qui les a reçus sait les
//! renouveler. Le même processus, fenêtre cachée (`--renouveler-google`), en redonne de
//! frais sans rien demander. « Dissocier » efface ce profil.
//!
//! Sous Linux la fenêtre est WebKitGTK : GDK forcé en X11 (la fenêtre tao est X11, sous
//! XWayland), webview incrusté comme widget GTK dans la vbox de tao (`build_gtk`) et boucle
//! GTK pompée — wry l'exige, sinon la fenêtre ne s'ouvre pas.

use std::collections::BTreeMap;
use std::io::Write;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

pub const ARG: &str = "--connexion-google";
/// Même processus, fenêtre cachée : cookies renouvelés d'un compte déjà connecté.
pub const ARG_RENEW: &str = "--renouveler-google";

/// Compte déjà connecté : renvoi immédiat vers Messages, avec des cookies neufs. Sinon, la
/// page de connexion s'affiche : il faut alors demander à la personne.
const RENEW_START: &str =
    "https://accounts.google.com/ServiceLogin?continue=https%3A%2F%2Fmessages.google.com%2Fweb%2F";
/// Temps laissé à la page Messages, une fois chargée, pour finir de renouveler les cookies.
const RENEW_SETTLE: Duration = Duration::from_secs(6);
/// Arrêt sur une autre page (connexion demandée) au-delà de ce délai : abandon.
const RENEW_STUCK: Duration = Duration::from_secs(12);
const RENEW_MAX: Duration = Duration::from_secs(45);
/// Code de sortie : page Google non chargée (réseau absent, veille). À réessayer.
const EXIT_NOT_LOADED: i32 = 4;

/// Pourquoi les cookies n'ont pas été renouvelés.
#[derive(Debug, PartialEq)]
pub enum RenewError {
    /// Google demande vraiment de se connecter : réessayer n'y changerait rien.
    SignIn,
    /// Réseau absent ou lent, PC mis en veille pendant l'essai… : à réessayer.
    Failed(String),
}

impl std::fmt::Display for RenewError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::SignIn => f.write_str("Google asks to sign in"),
            Self::Failed(why) => f.write_str(why),
        }
    }
}

/// Où en est le renouvellement caché.
#[derive(Debug, PartialEq)]
enum RenewStep {
    Wait,
    ReadCookies,
    SignIn,
    NotLoaded,
}

/// `loaded` : temps écoulé depuis la fin du chargement. `host` : site réellement affiché, lu
/// dans la page. L'adresse demandée ne suffit pas : une page d'erreur du navigateur la garde,
/// et passerait pour une demande de connexion, ou pour Messages avec les anciens cookies.
fn renew_step(loaded: Option<Duration>, host: Option<&str>, started: Duration) -> RenewStep {
    match (loaded, host) {
        (Some(t), Some("messages.google.com")) if t >= RENEW_SETTLE => RenewStep::ReadCookies,
        (Some(_), Some("messages.google.com")) => RenewStep::Wait,
        (Some(t), Some("accounts.google.com")) if t > RENEW_STUCK => RenewStep::SignIn,
        (Some(t), _) if t > RENEW_STUCK => RenewStep::NotLoaded,
        _ if started > RENEW_MAX => RenewStep::NotLoaded,
        _ => RenewStep::Wait,
    }
}

/// Connexion terminée : la page Messages est affichée et chargée. Les cookies seuls ne le disent
/// pas : le profil garde ceux d'avant, périmés, pendant que Google demande le mot de passe.
/// `known` : profil déjà connecté un jour. Messages peut alors s'afficher un instant avant de
/// renvoyer elle-même vers la connexion : elle doit rester en place un peu.
fn login_done(loaded: Option<Duration>, host: Option<&str>, known: bool) -> bool {
    let settle = if known { Duration::from_secs(4) } else { Duration::ZERO };
    loaded.is_some_and(|t| t >= settle) && host == Some("messages.google.com")
}

/// On part de la page Messages : c'est elle qui envoie vers la connexion Google et qui,
/// au retour, pose le cookie OSID dont l'association a besoin.
const START: &str = "https://messages.google.com/web/";
const COOKIE_URL: &str = "https://messages.google.com/web/";
/// Sans OSID, on attend encore ce délai après la connexion avant de partir quand même.
const OSID_GRACE: Duration = Duration::from_secs(90);

/// L'identité du navigateur de la fenêtre de connexion : RCSTalk doit se présenter
/// pareil à Google, sinon les cookies sont refusés.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Identity {
    pub user_agent: String,
    /// Valeur de l'en-tête `sec-ch-ua` (marques du navigateur).
    pub sec_ch_ua: String,
}

#[derive(Serialize, Deserialize)]
pub struct Login {
    pub cookies: BTreeMap<String, String>,
    pub identity: Option<Identity>,
    /// Résultat brut du script BotGuard (JSON : token, salt, ou error).
    pub botguard: Option<String>,
}

/// Résultat du script BotGuard (format de mautrix-gmessages).
#[derive(Debug, Default, Deserialize)]
pub struct BotGuardResult {
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub salt: String,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub user_agent: Option<String>,
    #[serde(default)]
    pub sec_ch_ua: Option<String>,
}

/// Le script de mautrix-gmessages, dont le résultat revient par le canal IPC de wry.
fn botguard_script() -> String {
    format!(
        "Promise.resolve(\n{}\n).then(r => window.ipc.postMessage(r.botguard_token))\
         .catch(e => window.ipc.postMessage(JSON.stringify({{error: String(e)}})));",
        include_str!("botguard.js")
    )
}

/// Délai maximal pour le jeton (le script abandonne lui-même à 25 s).
const BOTGUARD_WAIT: Duration = Duration::from_secs(40);

const IDENTITY_JS: &str = r#"JSON.stringify({
  user_agent: navigator.userAgent,
  sec_ch_ua: navigator.userAgentData
    ? navigator.userAgentData.brands.map(b => '"' + b.brand + '";v="' + b.version + '"').join(', ')
    : ''
})"#;

/// Dossier de WebView2, hors du dossier du programme (qui peut être protégé).
fn profile_dir() -> Option<std::path::PathBuf> {
    dirs::data_local_dir().map(|d| d.join("RCSTalk").join("WebView2"))
}

/// Oublie le compte Google connecté. Le navigateur peut mettre un instant à se fermer.
pub fn forget_profile() {
    let Some(dir) = profile_dir() else { return };
    for _ in 0..15 {
        if !dir.exists() || std::fs::remove_dir_all(&dir).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    tracing::warn!("profil WebView2 non effacé");
}

/// Mode renouvellement (Linux) : la fenêtre tao est créée visible (réalisée), le webview y
/// est incrusté comme widget GTK (`build_gtk`), puis on démappe synchrone sa carte X11 pour
/// qu'elle ne paraisse pas à l'écran. Renvoie la connexion et l'identifiant pour que la
/// boucle démappe de nouveau si la fenêtre revient à l'écran.
#[cfg(target_os = "linux")]
struct RenewHide {
    conn: x11rb::rust_connection::RustConnection,
    xid: u32,
}

/// État de carte X11 d'une fenêtre : UNMAPPED, UNVIEWABLE (retirée) ou VIEWABLE.
#[cfg(target_os = "linux")]
fn map_state(conn: &x11rb::rust_connection::RustConnection, xid: u32) -> Option<x11rb::protocol::xproto::MapState> {
    use x11rb::protocol::xproto::ConnectionExt as _;
    conn.get_window_attributes(xid)
        .ok()
        .and_then(|cookie| cookie.reply().ok())
        .map(|reply| reply.map_state)
}

#[cfg(target_os = "linux")]
fn hide_x11(window: &tao::window::Window) -> Option<RenewHide> {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use x11rb::connection::Connection as _;
    use x11rb::protocol::xproto::ConnectionExt as _;
    let xid = match window.window_handle() {
        Ok(handle) => match handle.as_raw() {
            RawWindowHandle::Xlib(x) => x.window as u32,
            _ => return None,
        },
        Err(_) => return None,
    };
    let Ok((conn, _)) = x11rb::connect(None) else {
        return None;
    };
    // À ce stade la carte demandée par tao (`show_all` à la création) est déjà traitée —
    // wry a réalisé la fenêtre en s'incruster — donc la démappe fait effet immédiatement.
    // Si elle était encore en file, la garde de la boucle la démappe dès qu'elle redevient
    // visible. tao croit la fenêtre affichée ; la poignée empruntée par wry reste valide.
    let _ = conn.unmap_window(xid);
    let _ = conn.flush();
    Some(RenewHide { conn, xid })
}

/// Côté fils : ouvre la fenêtre (cachée si `renew`), attend les cookies, les écrit, quitte.
/// Codes de sortie : 0 réussi, 1 fenêtre fermée, 2 WebView2 absent, 3 connexion à refaire,
/// 4 page non chargée (renouvellement).
pub fn run_window(renew: bool) -> ! {
    use tao::event::{Event, WindowEvent};
    use tao::event_loop::{ControlFlow, EventLoop};
    use tao::window::WindowBuilder;
    use wry::WebViewBuilder;

    crate::i18n::set_rust(&crate::settings::Settings::load().language);

    #[cfg(target_os = "linux")]
    {
        // La fenêtre de connexion est une fenêtre X11 (tao) : GDK doit choisir X11 lui
        // aussi, sinon il prend Wayland et l'incrustation de wry échoue (sous Wayland :
        // XWayland, voir Cargo.toml backend-winit-x11).
        unsafe { std::env::set_var("GDK_BACKEND", "x11") };
        if gtk::init().is_err() {
            eprintln!("GTK non initialisé : écran X absent ?");
            std::process::exit(2);
        }
    }

    let event_loop = EventLoop::new();
    let mut builder = WindowBuilder::new()
        .with_title(crate::i18n::tr("RCSTalk - sign in to Google"))
        .with_inner_size(tao::dpi::LogicalSize::new(480.0, 680.0));
    #[cfg(target_os = "linux")]
    {
        // Linux : la carte X11 de la fenêtre n'existe qu'une fois elle réalisée — tao ne
        // réalise pas une fenêtre cachée, et le webview incrusté (`build_gtk`) a besoin d'une
        // fenêtre réalisée pour charger. Le mode renouvellement la crée donc affichée, puis
        // on la démappe synchroniquement en X11 (voir [`hide_x11`] plus bas) : elle ne reste
        // pas à l'écran — tao la mappe à la création, d'où un bref flash au démarrage,
        // inhérent — et la carte reste valide (tao la croit affichée).
        builder = builder.with_visible(true);
    }
    #[cfg(not(target_os = "linux"))]
    {
        builder = builder.with_visible(!renew);
    }
    let window = builder
        .build(&event_loop)
        .unwrap_or_else(|e| {
            eprintln!("fenêtre de connexion tao : {e}");
            std::process::exit(2)
        });
    let botguard: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let bg_slot = botguard.clone();
    // Fin du chargement de la page affichée, et site qu'elle dit être.
    let loaded: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
    let loaded_slot = loaded.clone();
    let host: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let host_slot = host.clone();
    // Compte déjà connecté un jour dans ce profil : on passe par la page de connexion, qui ne
    // renvoie vers Messages qu'avec des cookies valables. Ouverte directement, Messages pourrait
    // s'afficher un instant avec les cookies périmés.
    let known = profile_dir().is_some_and(|d| d.exists());
    let mut context = wry::WebContext::new(profile_dir());
    let builder = WebViewBuilder::new_with_web_context(&mut context)
        .with_url(if renew || known { RENEW_START } else { START })
        .with_on_page_load_handler(move |event, _| {
            if let Ok(mut g) = loaded_slot.lock() {
                *g = matches!(event, wry::PageLoadEvent::Finished).then(Instant::now);
            }
            if let Ok(mut g) = host_slot.lock() {
                *g = None;
            }
        })
        .with_ipc_handler(move |req| {
            // Seule la page Messages peut rendre le jeton.
            if req.uri().host() != Some("messages.google.com") {
                return;
            }
            if let Ok(mut g) = bg_slot.lock() {
                *g = Some(req.body().clone());
            }
        });
    // Linux : le webview est incrusté comme widget GTK dans la vbox par défaut de tao
    // (`build_gtk`) : il remplit la fenêtre et suit ses redimensionnements (layout GTK).
    // La voie `build()` créerait une fenêtre X11 enfant de 200×200 sans redimensionnement
    // automatique — elle reste vide à l'écran (fenêtre de connexion blanche).
    #[cfg(target_os = "linux")]
    let webview = {
        use tao::platform::unix::WindowExtUnix as _;
        use wry::WebViewBuilderExtUnix as _;
        // tao ajoute un `gtk::Box` par défaut (`default_vbox`) : `build_gtk` le remplit
        // (pack_start, expand+fill). Repli défensif si jamais ce box manque.
        let res = match window.default_vbox() {
            Some(vbox) => builder.build_gtk(vbox),
            None => builder.build(&window),
        };
        res.unwrap_or_else(|e| {
            eprintln!("WebView wry : {e}");
            std::process::exit(2)
        })
    };
    #[cfg(not(target_os = "linux"))]
    let webview = builder
        .build(&window)
        .unwrap_or_else(|e| {
            eprintln!("WebView wry : {e}");
            std::process::exit(2)
        });

    let mut webview = Some(webview);
    #[cfg(target_os = "linux")]
    let mut renew_hide: Option<RenewHide> = None;
    #[cfg(target_os = "linux")]
    if renew {
        // Démappe synchrone en X11 : la fenêtre quitte l'écran tout de suite, sans passer
        // par le canal asynchrone de tao (lent : elle clignote plusieurs secondes). tao la
        // croit affichée, sa carte X11 reste valide ; le webview (widget GTK réalisé)
        // continue de charger hors écran.
        renew_hide = hide_x11(&window);
    }
    #[cfg(not(target_os = "linux"))]
    if renew {
        // wry affiche la fenêtre en l'incrustant (show_all) : la recacher pour le mode caché.
        window.set_visible(false);
    }
    let started_at = Instant::now();
    let period = Duration::from_millis(1500);
    let mut first_seen: Option<Instant> = None;
    let mut botguard_started: Option<Instant> = None;
    let mut cookies_ready: Option<BTreeMap<String, String>> = None;
    let identity: Arc<Mutex<Option<Identity>>> = Arc::new(Mutex::new(None));

    // Échéance fixe : les événements de la fenêtre (souris, clavier) ne la repoussent pas.
    let mut next_tick = Instant::now() + period;
    event_loop.run(move |event, _, control_flow| {
        #[cfg(target_os = "linux")]
        {
            // Boucle GTK : le rendu et le chargement de la page passent par elle. Les
            // réveils courts ci-dessous la pompent régulièrement.
            while gtk::events_pending() {
                gtk::main_iteration_do(false);
            }
        }
        #[cfg(target_os = "linux")]
        if let Some(h) = renew_hide.as_mut() {
            // Garde : tao et GDK croient la fenêtre affichée ; si elle revient à l'écran
            // (carte requise de nouveau), on la démappe immédiatement.
            use x11rb::connection::Connection as _;
            use x11rb::protocol::xproto::ConnectionExt as _;
            if map_state(&h.conn, h.xid) == Some(x11rb::protocol::xproto::MapState::VIEWABLE) {
                let _ = h.conn.unmap_window(h.xid);
                let _ = h.conn.flush();
            }
        }
        if let Event::WindowEvent {
            event: WindowEvent::CloseRequested,
            ..
        } = event
        {
            std::process::exit(1);
        }
        let now = Instant::now();
        if now < next_tick {
            // Réveil court : la boucle GTK avance, la logique garde son échéance fixe.
            *control_flow = ControlFlow::WaitUntil(now + Duration::from_millis(100));
            return;
        }
        next_tick = now + period;
        *control_flow = ControlFlow::WaitUntil(next_tick);
        let Some(view) = webview.as_ref() else { return };
        if identity.lock().map(|g| g.is_none()).unwrap_or(false) {
            let slot = identity.clone();
            let _ = view.evaluate_script_with_callback(IDENTITY_JS, move |r| {
                // Le résultat est la chaîne JSON, elle-même encodée en JSON.
                let parsed = serde_json::from_str::<String>(&r)
                    .ok()
                    .and_then(|s| serde_json::from_str::<Identity>(&s).ok());
                if let (Some(id), Ok(mut g)) = (parsed, slot.lock()) {
                    *g = Some(id);
                }
            });
        }
        let slot = host.clone();
        let _ = view.evaluate_script_with_callback("location.hostname", move |r| {
            if let Ok(mut g) = slot.lock() {
                *g = serde_json::from_str::<String>(&r).ok();
            }
        });
        let since_loaded = loaded.lock().ok().and_then(|g| *g).map(|at| at.elapsed());
        let shown = host.lock().ok().and_then(|g| g.clone());
        if renew {
            let code = match renew_step(since_loaded, shown.as_deref(), started_at.elapsed()) {
                RenewStep::Wait => return,
                RenewStep::NotLoaded => EXIT_NOT_LOADED,
                RenewStep::SignIn => 3,
                RenewStep::ReadCookies => {
                    let cookies = read_cookies(view)
                        .filter(|m| m.contains_key("OSID") && m.contains_key("SAPISID"));
                    if let Some(cookies) = cookies {
                        let identity = identity.lock().ok().and_then(|g| g.clone());
                        finish(&mut webview, Ok(Login { cookies, identity, botguard: None }));
                    }
                    // Messages s'affiche : Google ne demande pas de se connecter. Les
                    // cookies peuvent encore arriver ; sinon, l'essai sera refait.
                    if started_at.elapsed() < RENEW_MAX {
                        return;
                    }
                    EXIT_NOT_LOADED
                }
            };
            finish(&mut webview, Err(code));
        }
        // 1. Attendre la connexion (page Messages affichée, et cookies, dont OSID).
        if cookies_ready.is_none() {
            if !login_done(since_loaded, shown.as_deref(), known) {
                first_seen = None;
                return;
            }
            let Some(map) = read_cookies(view).filter(|m| m.contains_key("SAPISID")) else { return };
            let since = *first_seen.get_or_insert_with(Instant::now);
            if !(map.contains_key("OSID") || since.elapsed() > OSID_GRACE) {
                return;
            }
            cookies_ready = Some(map);
        }
        // 2. Fabriquer le jeton BotGuard dans la page, juste avant de partir.
        let started = *botguard_started.get_or_insert_with(|| {
            let _ = view.evaluate_script(&botguard_script());
            Instant::now()
        });
        let token = botguard.lock().ok().and_then(|g| g.clone());
        if token.is_some() || started.elapsed() > BOTGUARD_WAIT {
            // Relire les cookies : la page a pu les renouveler entre-temps.
            let map = read_cookies(view)
                .or_else(|| cookies_ready.clone())
                .unwrap_or_default();
            let login = Login {
                cookies: map,
                identity: identity.lock().ok().and_then(|g| g.clone()),
                botguard: token,
            };
            window.set_visible(false);
            finish(&mut webview, Ok(login));
        }
    })
}

/// Cookies de Messages, s'il y a un compte connecté.
fn read_cookies(view: &wry::WebView) -> Option<BTreeMap<String, String>> {
    let map: BTreeMap<String, String> = view
        .cookies_for_url(COOKIE_URL)
        .ok()?
        .iter()
        .map(|c| (c.name().to_string(), c.value().to_string()))
        .collect();
    map.contains_key("SID").then_some(map)
}

/// Fin du fils : écrit le résultat (ou rend le code de sortie de l'échec), puis ferme le navigateur et lui laisse le temps
/// d'enregistrer son profil (un arrêt brutal perdrait les derniers cookies).
fn finish(webview: &mut Option<wry::WebView>, login: Result<Login, i32>) -> ! {
    if let Ok(l) = &login {
        let json = serde_json::to_string(l).unwrap_or_default();
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(json.as_bytes());
        let _ = out.flush();
    }
    drop(webview.take());
    std::thread::sleep(Duration::from_secs(2));
    std::process::exit(login.err().unwrap_or(0))
}

/// Cookies renouvelés sans rien demander.
pub async fn google_renew() -> Result<Login, RenewError> {
    let failed = |e: std::io::Error| RenewError::Failed(e.to_string());
    let exe = std::env::current_exe().map_err(failed)?;
    let child = tokio::process::Command::new(exe)
        .arg(ARG_RENEW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(RENEW_MAX + Duration::from_secs(20), child)
        .await
        .map_err(|_| RenewError::Failed("timed out".into()))?
        .map_err(failed)?;
    match out.status.code() {
        Some(0) => serde_json::from_slice(&out.stdout).map_err(|_| RenewError::Failed("unreadable response".into())),
        Some(3) => Err(RenewError::SignIn),
        Some(EXIT_NOT_LOADED) => Err(RenewError::Failed("Google page not loaded".into())),
        c => Err(RenewError::Failed(format!("exit code {c:?}"))),
    }
}

/// Côté application : lance la fenêtre de connexion et rend cookies et identité.
pub async fn google_login() -> Result<Login, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let out = tokio::process::Command::new(exe)
        .arg(ARG)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| crate::i18n::trf("could not open the sign-in window: {}", &[&e]))?;
    match out.status.code() {
        Some(0) => {}
        Some(1) => return Err(crate::i18n::tr("Google sign-in cancelled.").into()),
        _ => {
            // Moteur de la fenêtre : WebView2 sur Windows, WebKitGTK sur Linux.
            let moteur = if cfg!(windows) { "WebView2" } else { "WebKitGTK" };
            return Err(crate::i18n::trf("could not open the sign-in window: {}", &[&moteur]));
        }
    }
    serde_json::from_slice(&out.stdout)
        .map_err(|_| crate::i18n::tr("unreadable response from the sign-in window.").into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connexion_terminee() {
        let s = Duration::from_secs;
        // Mot de passe demandé alors que le profil garde d'anciens cookies : on attend.
        assert!(!login_done(Some(s(60)), Some("accounts.google.com"), true));
        assert!(!login_done(None, Some("messages.google.com"), false));
        assert!(!login_done(Some(s(5)), None, true));
        assert!(!login_done(Some(s(1)), Some("messages.google.com"), true));
        assert!(login_done(Some(s(4)), Some("messages.google.com"), true));
        assert!(login_done(Some(s(0)), Some("messages.google.com"), false));
    }

    #[test]
    fn etapes_du_renouvellement() {
        let s = Duration::from_secs;
        let messages = Some("messages.google.com");
        let accounts = Some("accounts.google.com");
        // Page d'erreur du navigateur (réseau absent) : jamais une demande de connexion.
        assert_eq!(renew_step(Some(s(13)), Some("chromewebdata"), s(14)), RenewStep::NotLoaded);
        assert_eq!(renew_step(Some(s(13)), None, s(14)), RenewStep::NotLoaded);
        assert_eq!(renew_step(Some(s(13)), accounts, s(14)), RenewStep::SignIn);
        // Passage normal par la connexion Google, puis Messages.
        assert_eq!(renew_step(Some(s(2)), accounts, s(3)), RenewStep::Wait);
        assert_eq!(renew_step(Some(s(2)), messages, s(5)), RenewStep::Wait);
        assert_eq!(renew_step(Some(s(6)), messages, s(9)), RenewStep::ReadCookies);
        // Chargement sans fin, ou PC mis en veille pendant l'essai.
        assert_eq!(renew_step(None, None, s(30)), RenewStep::Wait);
        assert_eq!(renew_step(None, None, s(3600)), RenewStep::NotLoaded);
    }
}
