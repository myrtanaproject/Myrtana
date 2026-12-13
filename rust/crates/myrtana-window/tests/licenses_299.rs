//! Task 299: the licence folder next to the program and the About line that points to it (English).

use std::path::Path;

use myrtana_window::{LICENSES_DIR_NAME, LICENSES_HINT, OPEN_FOLDER_BUTTON, licenses_dir};

#[test]
fn hint_points_to_the_licenses_folder() {
    assert!(LICENSES_HINT.contains("LICENSES folder next to the program"));
    assert_eq!(LICENSES_DIR_NAME, "LICENSES");
    assert_eq!(OPEN_FOLDER_BUTTON, "Open folder");
}

#[test]
fn licenses_dir_is_next_to_the_executable() {
    let exe = Path::new("C:/Programs/Myrtana/myrtana-window.exe");
    let dir = licenses_dir(exe);
    assert_eq!(dir.parent(), exe.parent());
    assert!(dir.ends_with("LICENSES"));
}

#[test]
fn about_states_the_agpl_licence_and_its_file() {
    use myrtana_window::{
        ABOUT_LICENSE_LINE, OPEN_LICENSE_BUTTON, PROJECT_LICENSE_FILE, project_license_path,
    };
    assert_eq!(ABOUT_LICENSE_LINE, "Licensed under AGPL-3.0");
    assert_eq!(OPEN_LICENSE_BUTTON, "Open license file");
    assert_eq!(PROJECT_LICENSE_FILE, "Myrtana.txt");
    let exe = Path::new("C:/Programs/Myrtana/myrtana-window.exe");
    let file = project_license_path(exe);
    assert_eq!(file.parent(), Some(licenses_dir(exe).as_path()));
    assert!(file.ends_with("Myrtana.txt"));
}
