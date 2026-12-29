//! Appels directs à X11 que Slint ne propose pas : barre des tâches (KWin), premier plan,
//! zone de travail, son, lancement au démarrage. Une seule connexion partagée entre les
//! fils (x11rb synchronise en interne) et des messages EWMH faits main (x11rb n'a pas de
//! helper pour ceux-ci). La boîte de dialogue passe par le portail XDG, la veille/reveil
//! par logind (DBus).

use std::cell::Cell;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{LazyLock, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use raw_window_handle::{
    DisplayHandle, HandleError, HasDisplayHandle, HasWindowHandle, RawDisplayHandle, RawWindowHandle,
    WindowHandle, XlibDisplayHandle, XlibWindowHandle,
};
use slint::winit_030::{self, EventLoopBuilder};
use slint::{BackendSelector, PlatformError};
use x11rb::connection::Connection;
use x11rb::protocol::randr::ConnectionExt as RandrExt;
use x11rb::protocol::xproto::*;

type Conn = x11rb::rust_connection::RustConnection;

struct Screen {
    conn: &'static Conn,
    root: u32,
}

/// Une seule connexion au serveur X, fugace pour avoir une durée `'static`. x11rb
/// synchronise en interne : les fils peuvent la partager (fils de sondage,…).
fn screen() -> &'static Screen {
    static SCREEN: OnceLock<Screen> = OnceLock::new();
    SCREEN.get_or_init(|| {
        let (conn, number) = x11rb::connect(None).expect("connexion X11");
        let conn: &'static Conn = Box::leak(Box::new(conn));
        let root = conn.setup().roots[number].root;
        Screen { conn, root }
    })
}

static ATOMS: LazyLock<Mutex<HashMap<&'static str, u32>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Atom d'un nom, interné une fois puis mémorisé : les numéros changent de session en session.
fn atom(name: &'static str) -> u32 {
    let mut cache = ATOMS.lock().unwrap();
    if let Some(a) = cache.get(name) {
        return *a;
    }
    let a = screen().conn.intern_atom(false, name.as_bytes()).unwrap().reply().unwrap().atom;
    cache.insert(name, a);
    a
}

/// Valeurs d'une property de format 32 (vide si absente ou d'un autre format).
fn read_u32(conn: &Conn, win: u32, prop: u32, type_: AtomEnum, max: u32) -> Vec<u32> {
    let reply = conn
        .get_property(false, win, prop, type_, 0, max)
        .ok()
        .and_then(|c| c.reply().ok());
    match reply {
        Some(r) if r.format == 32 => r.value32().map(|it| it.map(|x| x as u32).collect()).unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// Message client fait main (x11rb n'a pas de helper plus haut) : `win` est la fenêtre
/// visée (champ « window » de l'événement), envoyé à la racine avec le masque éprouvé
/// traverse les gestionnaires de fenêtres (EWMH : les messages d'état vont à la racine).
fn send_msg(conn: &Conn, win: u32, kind: u32, data: [u32; 5]) {
    let msg = ClientMessageEvent::new(32, win, kind, ClientMessageData::from(data));
    let mask = EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY;
    let _ = conn.send_event(false, screen().root, mask, msg);
    let _ = conn.flush();
}

/// Ajoute ou retire un atom de `_NET_WM_STATE` (action 1 ou 0).
fn set_state(conn: &Conn, win: u32, name: &'static str, add: bool) {
    let action = if add { 1 } else { 0 };
    send_msg(conn, win, atom("_NET_WM_STATE"), [action, atom(name), 0, 0, 0]);
}

/// Poignée d'une fenêtre Slint (identifiant X11), une fois affichée.
pub fn hwnd(w: &slint::Window) -> Option<isize> {
    match w.window_handle().window_handle().ok()?.as_raw() {
        RawWindowHandle::Xlib(h) => Some(h.window as isize),
        _ => None,
    }
}

/// La fenêtre a le focus clavier (elle est au premier plan).
pub fn is_foreground(w: &slint::Window) -> bool {
    w.is_visible() && hwnd(w).is_some_and(|h| h == LAST_FOREGROUND.load(Ordering::Relaxed))
}

pub fn bring_to_front(w: &slint::Window) {
    if let Some(xid) = hwnd(w) {
        // `_NET_ACTIVE_WINDOW` à la racine, fenêtre visée dans le champ « window » :
        // le gestionnaire la soulève et la focus.
        let s = screen();
        send_msg(s.conn, xid as u32, atom("_NET_ACTIVE_WINDOW"), [1, x11rb::CURRENT_TIME, 0, 0, 0]);
    }
}

thread_local! {
    static WITHOUT_FOCUS: Cell<bool> = const { Cell::new(false) };
}

/// Prépare Slint, avant la première fenêtre : celles créées dans [`without_focus`]
/// s'affichent toujours sans prendre le focus (X11 : le gestionnaire active une autre
/// fenêtre). Lance aussi les fils de sondage du premier plan et de la réduction.
pub fn init_windows() -> Result<(), PlatformError> {
    // Le backend winit ne crée un fil avec événements utilisateur que si on ne lui donne
    // aucun builder : lui en donner un, forcé sur la plateforme X11 (le `post` de Slint
    // a besoin des événements utilisateur).
    let mut builder: EventLoopBuilder = winit_030::winit::event_loop::EventLoop::with_user_event();
    winit_030::winit::platform::x11::EventLoopBuilderExtX11::with_x11(&mut builder);
    BackendSelector::new()
        .with_winit_event_loop_builder(builder)
        .with_winit_window_attributes_hook(|a| if WITHOUT_FOCUS.get() { a.with_active(false) } else { a })
        .select()?;
    thread::spawn(poll_foreground);
    thread::spawn(poll_minimize);
    thread::spawn(discover_main);
    Ok(())
}

/// Crée une fenêtre qui ne prendra pas le focus en s'affichant.
pub fn without_focus<T>(create: impl FnOnce() -> T) -> T {
    WITHOUT_FOCUS.with(|c| c.set(true));
    let w = create();
    WITHOUT_FOCUS.with(|c| c.set(false));
    w
}

static LAST_FOREGROUND: AtomicIsize = AtomicIsize::new(0);

static FOREGROUND_HANDLER: OnceLock<Box<dyn Fn(isize) + Send + Sync>> = OnceLock::new();

/// Sonde le `_NET_ACTIVE_WINDOW` de la racine toutes les 150 ms ; appelle le handler
/// quand il change (0 si aucune fenêtre active).
fn poll_foreground() {
    let s = screen();
    let active = atom("_NET_ACTIVE_WINDOW");
    let mut last = 0u32;
    loop {
        let now = read_u32(s.conn, s.root, active, AtomEnum::WINDOW, 1).first().copied().unwrap_or(0);
        if now != last {
            last = now;
            let value = now as isize;
            LAST_FOREGROUND.store(value, Ordering::Relaxed);
            if let Some(f) = FOREGROUND_HANDLER.get() {
                f(value);
            }
        }
        thread::sleep(Duration::from_millis(150));
    }
}

/// Appelle `f` (dans le fil de l'interface, par sa boucle d'événements) à chaque
/// changement de fenêtre au premier plan, avec la poignée de la nouvelle. À appeler
/// depuis ce fil.
pub fn on_foreground_changed(f: impl Fn(isize) + Send + Sync + 'static) {
    if FOREGROUND_HANDLER.set(Box::new(f)).is_err() {
        return;
    }
    // Sync initial : la fenêtre courante tout de suite (le sondage ne part qu'au changement).
    let s = screen();
    let now = read_u32(s.conn, s.root, atom("_NET_ACTIVE_WINDOW"), AtomEnum::WINDOW, 1)
        .first().copied().unwrap_or(0) as isize;
    LAST_FOREGROUND.store(now, Ordering::Relaxed);
    if let Some(f) = FOREGROUND_HANDLER.get() {
        f(now);
    }
}

static MINIMIZE_HANDLER: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

/// Appelle `f` quand on réduit une fenêtre absente de la barre des tâches.
pub fn on_minimize_off_taskbar(f: impl Fn() + Send + Sync + 'static) {
    let _ = MINIMIZE_HANDLER.set(Box::new(f));
}

/// La fenêtre principale (la seule qui entre ou sort de la barre des tâches) et son état.
static MAIN_XID: OnceLock<u32> = OnceLock::new();
static IN_TASKBAR: AtomicBool = AtomicBool::new(true);
/// État de barre des tâches voulu, mémorisé même avant que la fenêtre X11 n'existe (au
/// lancement le backend ne la crée qu'au démarrage de la boucle, après les callbacks mis
/// en file) : [`discover_main`] l'applique dès qu'elle apparaît.
static WANTED_TASKBAR: AtomicBool = AtomicBool::new(true);

/// Sonde le `_NET_WM_STATE` de la fenêtre principale pour `_NET_WM_STATE_HIDDEN` : réduite
/// alors qu'elle est absente de la barre des tâches, elle resterait en petit bandeau au
/// bas de l'écran, on appelle le handler (l'interface la cache).
fn poll_minimize() {
    let s = screen();
    let state = atom("_NET_WM_STATE");
    let hidden = atom("_NET_WM_STATE_HIDDEN");
    let mut was_hidden = false;
    let mut taskbar = true;
    loop {
        let in_taskbar = IN_TASKBAR.load(Ordering::Relaxed);
        if in_taskbar != taskbar {
            taskbar = in_taskbar;
            was_hidden = false;
        }
        if let Some(main) = MAIN_XID.get().copied() {
            let now = read_u32(s.conn, main, state, AtomEnum::ATOM, 8).contains(&hidden);
            if now && !was_hidden && !in_taskbar && let Some(f) = MINIMIZE_HANDLER.get() {
                f();
            }
            was_hidden = now;
        }
        thread::sleep(Duration::from_millis(150));
    }
}

/// Pose les états EWMH de la fenêtre principale et retient son identifiant.
fn apply_taskbar(xid: u32, in_taskbar: bool) {
    let _ = MAIN_XID.set(xid);
    IN_TASKBAR.store(in_taskbar, Ordering::Relaxed);
    let conn = screen().conn;
    set_state(conn, xid, "_NET_WM_STATE_SKIP_TASKBAR", !in_taskbar);
    set_state(conn, xid, "_NET_WM_STATE_SKIP_PAGER", !in_taskbar);
}

/// Retire la fenêtre de la barre des tâches (ou l'y remet) : `_NET_WM_STATE_SKIP_TASKBAR`
/// et `_NET_WM_STATE_SKIP_PAGER`, la voie EWMH (KWin met la barre à jour tout de suite).
/// La fenêtre principale est enregistrée ici (la seule à appeler ceci). Avant que la
/// fenêtre X11 n'existe, l'intention est mémorisée et [`discover_main`] l'applique.
pub fn set_in_taskbar(w: &slint::Window, in_taskbar: bool) {
    WANTED_TASKBAR.store(in_taskbar, Ordering::Relaxed);
    let Some(xid) = hwnd(w) else { return };
    apply_taskbar(xid as u32, in_taskbar);
}

/// Découvre la fenêtre principale au lancement : le backend Slint ne crée la fenêtre X11
/// qu'au démarrage de la boucle d'événements, après les callbacks mis en file, donc
/// [`set_in_taskbar`] la trouve parfois absente. Sonde l'arbre X11 (les fenêtres gérées
/// sont rattachées à des cadres : parcours complet) et retient la première fenêtre de ce
/// processus (`_NET_WM_PID`), puis applique l'intention de barre des tâches. Se termine
/// une fois la fenêtre principale trouvée.
fn discover_main() {
    let s = screen();
    let pid = std::process::id() as u32;
    let pid_atom = atom("_NET_WM_PID");
    loop {
        if MAIN_XID.get().is_some() {
            return;
        }
        let mut stack = vec![s.root];
        while let Some(w) = stack.pop() {
            let kids = s.conn
                .query_tree(w)
                .ok()
                .and_then(|c| c.reply().ok())
                .map(|r| r.children)
                .unwrap_or_default();
            stack.extend(kids);
            if read_u32(s.conn, w, pid_atom, AtomEnum::CARDINAL, 1).first() == Some(&pid) {
                apply_taskbar(w, WANTED_TASKBAR.load(Ordering::Relaxed));
                return;
            }
        }
        thread::sleep(Duration::from_millis(150));
    }
}

static TOP_HANDLER: OnceLock<Box<dyn Fn(isize) + Send + Sync>> = OnceLock::new();

/// Appelle `f` quand le menu « toujours au premier plan » a été choisi. Sur Linux le
/// gestionnaire gère les priorités lui-même et Slint positionne la fenêtre au-dessus
/// (`always-on-top`) : ce menu n'existe pas, le handler est mémorisé, jamais appelé.
pub fn on_top_chosen(f: impl Fn(isize) + Send + Sync + 'static) {
    let _ = TOP_HANDLER.set(Box::new(f));
}

/// Case cochée du menu de la barre de titre : la barre de titre de Slint n'a pas de menu,
/// rien à faire.
pub fn set_on_top_menu(_w: &slint::Window, _checked: bool, _label: &str) {}

/// Fenêtre utilitaire (petite, hors barre des tâches) : property EWMH
/// `_NET_WM_WINDOW_TYPE_UTILITY` posée, puis `_NET_WM_STATE_SKIP_TASKBAR` et
/// `_NET_WM_STATE_SKIP_PAGER` ajoutés (KWin retire l'entrée de la barre tout de suite).
pub fn set_tool_window(w: &slint::Window) {
    let Some(xid) = hwnd(w) else { return };
    let s = screen();
    let type_ = atom("_NET_WM_WINDOW_TYPE_UTILITY").to_ne_bytes();
    let _ = s.conn
        .change_property(
            PropMode::REPLACE,
            xid as u32,
            atom("_NET_WM_WINDOW_TYPE"),
            AtomEnum::ATOM,
            32,
            1,
            &type_,
        )
        .map(|cookie| cookie.ignore_error());
    set_state(s.conn, xid as u32, "_NET_WM_STATE_SKIP_TASKBAR", true);
    set_state(s.conn, xid as u32, "_NET_WM_STATE_SKIP_PAGER", true);
}

/// Clignote l'icône de la barre des tâches : rien à faire sur Linux (pas d'équivalent
/// direct, le gestionnaire distingue le focus par lui-même).
pub fn flash(_w: &slint::Window) {}

/// Zone de travail de l'écran principal (sans les barres), en pixels physiques :
/// `_NET_WORKAREA` de la racine. XWayland ne le pose pas : repli sur l'écran entier.
pub fn work_area() -> (i32, i32, i32, i32) {
    let s = screen();
    let wa = read_u32(s.conn, s.root, atom("_NET_WORKAREA"), AtomEnum::CARDINAL, 4);
    if wa.len() == 4 {
        let (x, y, w, h) = (wa[0] as i32, wa[1] as i32, wa[2] as i32, wa[3] as i32);
        return (x, y, x + w, y + h);
    }
    virtual_screen()
}

/// Rectangle de l'ensemble des écrans (gauche, haut, droite, bas) : la boîte englobante
/// des écrans actifs (randr). Aucun écran actif : un écran raisonnable par défaut.
pub fn virtual_screen() -> (i32, i32, i32, i32) {
    let s = screen();
    let monitors = s.conn.randr_get_monitors(s.root, true).ok().and_then(|c| c.reply().ok());
    let monitors = monitors.map(|r| r.monitors).unwrap_or_default();
    if monitors.is_empty() {
        return (0, 0, 1280, 720);
    }
    let (mut l, mut t, mut r, mut b) = (i32::MAX, i32::MAX, i32::MIN, i32::MIN);
    for m in &monitors {
        l = l.min(m.x as i32);
        t = t.min(m.y as i32);
        r = r.max(m.x as i32 + m.width as i32);
        b = b.max(m.y as i32 + m.height as i32);
    }
    (l, t, r, b)
}

/// Un programme occupe tout l'écran (film, jeu, présentation) : la fenêtre au premier
/// plan est en plein écran. Le gestionnaire retient alors ses propres notifications
/// comme sur Windows.
pub fn full_screen() -> bool {
    let xid = LAST_FOREGROUND.load(Ordering::Relaxed);
    if xid == 0 {
        return false;
    }
    let s = screen();
    let state = read_u32(s.conn, xid as u32, atom("_NET_WM_STATE"), AtomEnum::ATOM, 8);
    state.contains(&atom("_NET_WM_STATE_FULLSCREEN"))
}

static RESUME_HANDLER: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

/// Appelle `f` (depuis un fil du système) quand le PC sort de veille : signal logind
/// `PrepareForSleep` avec départ faux (retour de veille). Bus inaccessible : avertissement,
/// pas de retry.
pub fn on_resume(f: impl Fn() + Send + Sync + 'static) {
    if RESUME_HANDLER.set(Box::new(f)).is_err() {
        return;
    }
    thread::spawn(|| {
        let conn = match zbus::blocking::Connection::system() {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "bus système inaccessible (veille/reveil)");
                return;
            }
        };
        let proxy = match zbus::blocking::Proxy::new(
            &conn,
            "org.freedesktop.login1",
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
        ) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "logind inaccessible (veille/reveil)");
                return;
            }
        };
        let iter = match proxy.receive_signal("PrepareForSleep") {
            Ok(i) => i,
            Err(e) => {
                tracing::warn!(error = %e, "signal PrepareForSleep inaccessible");
                return;
            }
        };
        for msg in iter {
            let Ok((start,)) = msg.body().deserialize::<(bool,)>() else { continue };
            if !start && let Some(f) = RESUME_HANDLER.get() {
                f();
            }
        }
    });
}

/// Son du bureau libre « Nouveau message instantané » (freedesktop), en arrière-plan.
pub fn play_message_sound() {
    let sound = "/usr/share/sounds/freedesktop/stereo/message-new-instant.oga";
    let _ = std::process::Command::new("paplay")
        .arg(sound)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

/// Argument ajouté au lancement par le système (lancement au démarrage).
pub const STARTUP_ARG: &str = "--demarrage";

/// Fichier d'autostart XDG (`~/.config/autostart/rcstalk.desktop`).
fn autostart_file() -> Option<PathBuf> {
    dirs::config_dir().map(|d| d.join("autostart").join("rcstalk.desktop"))
}

/// Lance RCSTalk à l'ouverture de la session (autostart XDG). Lancement hors AppImage :
/// l'exécution courante ; sous AppImage, le fichier AppImage lui-même.
pub fn set_start_with_windows(on: bool) {
    let Some(file) = autostart_file() else { return };
    if on {
        let exe = std::env::var_os("APPIMAGE").map(PathBuf::from).or_else(|| std::env::current_exe().ok());
        let Some(exe) = exe else { return };
        if let Some(parent) = file.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let content = format!(
            "[Desktop Entry]\nType=Application\nName=RCSTalk\nExec=\"{}\" {}\n",
            exe.display(),
            STARTUP_ARG
        );
        let _ = std::fs::write(&file, content);
    } else {
        let _ = std::fs::remove_file(&file);
    }
}

/// Le lancement au démarrage est inscrit (fichier d'autostart).
pub fn starts_with_windows() -> bool {
    autostart_file().is_some_and(|f| f.exists())
}

/// Le thème KDE est sombre : premier composant de `BackgroundNormal` de `[Colors:View]`
/// dans `~/.config/kdeglobals` sous 128. Fichier absent : clair.
pub fn system_dark() -> bool {
    let Some(path) = dirs::config_dir().map(|d| d.join("kdeglobals")) else { return false };
    let Ok(content) = std::fs::read_to_string(&path) else { return false };
    let mut in_section = false;
    for line in content.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_section = line == "[Colors:View]";
            continue;
        }
        if in_section && line.starts_with("BackgroundNormal=") {
            let value = &line["BackgroundNormal=".len()..];
            let first = value.split(',').next().and_then(|c| c.trim().parse::<i32>().ok());
            return first.is_some_and(|c| c < 128);
        }
    }
    false
}

/// Menus dessinés par le système : sur Linux Slint dessine ses propres menus (thème
/// intégré), rien à faire.
pub fn set_menu_theme(_theme: i32) {}

/// La barre des tâches est claire (l'icône monochrome doit alors être foncée) : le thème
/// KDE clair.
pub fn taskbar_light() -> bool {
    !system_dark()
}

/// Attend la fin d'un autre processus, `ms` millisecondes au plus : sondage de
/// `/proc/<pid>` toutes les 50 ms (processus fini ou zombie : terminé).
pub fn wait_for_exit(pid: u32, ms: u32) {
    let deadline = Instant::now() + Duration::from_millis(ms as u64);
    loop {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => return,
            Ok(stat) => {
                // État après le dernier « ) » (le nom de commande peut contenir des espaces).
                let state = stat.rsplit_once(')').map(|(_, rest)| rest.split_whitespace().next().unwrap_or(""));
                if state == Some("Z") {
                    return;
                }
            }
        }
        if Instant::now() >= deadline {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Socket de la première instance (les lancements suivants lui demandent de se montrer).
fn instance_socket() -> PathBuf {
    let dir = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/tmp"));
    dir.join("rcstalk-instance.sock")
}

static SHOW_HANDLER: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

/// Vrai pour la première instance. Une seconde demande à la première de se montrer
/// (socket Unix) et rend faux. Le fil d'écoute dure tant que le processus.
pub fn claim_single_instance() -> bool {
    let path = instance_socket();
    let listener = match UnixListener::bind(&path) {
        Ok(l) => l,
        Err(_) => {
            // Quelque chose écoute déjà : lui demander de se montrer.
            if let Ok(mut c) = UnixStream::connect(&path) {
                let _ = c.write_all(b"montrer");
                let _ = c.flush();
                return false;
            }
            // Socket périmé (instance précédente morte sans ménage) : le retirer, réessayer.
            let _ = std::fs::remove_file(&path);
            match UnixListener::bind(&path) {
                Ok(l) => l,
                Err(e) => {
                    tracing::warn!(error = %e, "socket d'instance indisponible, lancement quand même");
                    return true;
                }
            }
        }
    };
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            // L'interface n'enregistre le handler qu'après son démarrage : attendre.
            while SHOW_HANDLER.get().is_none() {
                thread::sleep(Duration::from_millis(50));
            }
            let mut buf = [0u8; 8];
            let _ = conn.read(&mut buf);
            if let Some(f) = SHOW_HANDLER.get() {
                f();
            }
        }
    });
    true
}

/// Appelle `f` (depuis un fil du système) chaque fois qu'un second lancement demande
/// d'afficher la fenêtre. Le fil d'écoute est lancé par [`claim_single_instance`].
pub fn on_show_requested(f: impl Fn() + Send + Sync + 'static) {
    let _ = SHOW_HANDLER.set(Box::new(f));
}

/// Ouvre une adresse web ou un fichier avec l'application choisie dans le système
/// (xdg-open). L'appelant vérifie avant ce qu'il ouvre (adresses http(s), types de
/// fichiers sans danger). Faux : rien n'a pu s'ouvrir (xdg-open absent, par exemple).
pub fn open(target: &str) -> bool {
    match std::process::Command::new("xdg-open")
        .arg(target)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(_) => true,
        Err(e) => {
            tracing::warn!(error = %e, "ouverture impossible");
            false
        }
    }
}

/// Fenêtre parente d'une boîte de dialogue, passée d'un fil à l'autre par sa poignée
/// (identifiant X11).
pub struct Parent(pub isize);

impl HasWindowHandle for Parent {
    fn window_handle(&self) -> Result<WindowHandle<'_>, HandleError> {
        if self.0 == 0 {
            return Err(HandleError::Unavailable);
        }
        let raw = RawWindowHandle::Xlib(XlibWindowHandle::new(self.0 as core::ffi::c_ulong));
        // La fenêtre reste ouverte pendant la boîte (sinon le portail ignore la poignée).
        Ok(unsafe { WindowHandle::borrow_raw(raw) })
    }
}

impl HasDisplayHandle for Parent {
    fn display_handle(&self) -> Result<DisplayHandle<'_>, HandleError> {
        let raw = RawDisplayHandle::Xlib(XlibDisplayHandle::new(None, 0));
        Ok(unsafe { DisplayHandle::borrow_raw(raw) })
    }
}
