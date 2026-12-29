//! Appels directs au système que Slint ne propose pas, par plateforme : barre des tâches,
//! premier plan, zone de travail, son, lancement au démarrage. Le module Windows et le
//! module Linux exposent la même surface ; les appelants sont identiques des deux côtés.

#[cfg(windows)]
mod win32;
#[cfg(windows)]
pub use win32::*;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;