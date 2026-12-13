//! Task 298: the title of the program window is "Myrtana" (English); the icon and the .exe
//! resource are not part of this change.

use myrtana_window::WINDOW_TITLE;

#[test]
fn window_title_is_myrtana() {
    assert_eq!(WINDOW_TITLE, "Myrtana");
}
