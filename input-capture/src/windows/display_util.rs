use windows::Win32::Foundation::RECT;

use crate::Position;

fn is_within_dp_region(point: (i32, i32), display: &RECT) -> bool {
    [
        Position::Left,
        Position::Right,
        Position::Top,
        Position::Bottom,
    ]
    .iter()
    .all(|&pos| is_within_dp_boundary(point, display, pos))
}

fn is_within_dp_boundary(point: (i32, i32), display: &RECT, pos: Position) -> bool {
    let (x, y) = point;
    match pos {
        Position::Left => display.left <= x,
        Position::Right => display.right > x,
        Position::Top => display.top <= y,
        Position::Bottom => display.bottom > y,
    }
}

/// returns whether the given position is within the display bounds with respect to the given
/// barrier position
///
/// # Arguments
///
/// * `x`:
/// * `y`:
/// * `displays`:
/// * `pos`:
///
/// returns: bool
///
fn in_bounds(point: (i32, i32), displays: &[RECT], pos: Position) -> bool {
    displays
        .iter()
        .any(|d| is_within_dp_boundary(point, d, pos))
}

fn in_display_region(point: (i32, i32), displays: &[RECT]) -> bool {
    displays.iter().any(|d| is_within_dp_region(point, d))
}

fn moved_across_boundary(
    prev_pos: (i32, i32),
    curr_pos: (i32, i32),
    displays: &[RECT],
    pos: Position,
) -> bool {
    /* was within bounds, but is not anymore */
    in_display_region(prev_pos, displays) && !in_bounds(curr_pos, displays, pos)
}

pub(crate) fn entered_barrier(
    prev_pos: (i32, i32),
    curr_pos: (i32, i32),
    displays: &[RECT],
) -> Option<Position> {
    [
        Position::Left,
        Position::Right,
        Position::Top,
        Position::Bottom,
    ]
    .into_iter()
    .find(|&pos| moved_across_boundary(prev_pos, curr_pos, displays, pos))
}

///
/// clamp point to display bounds
///
/// # Arguments
///
/// * `prev_point`: coordinates, the cursor was before entering, within bounds of a display
/// * `entry_point`: point to clamp
///
/// returns: (i32, i32), the corrected entry point
///
pub(crate) fn clamp_to_display_bounds(
    display_regions: &[RECT],
    prev_point: (i32, i32),
    point: (i32, i32),
) -> (i32, i32) {
    /* find display where movement came from */
    let display = display_regions
        .iter()
        .find(|&d| is_within_dp_region(prev_point, d))
        .unwrap();

    /* clamp to bounds (inclusive) */
    let (x, y) = point;
    let (min_x, max_x) = (display.left, display.right - 1);
    let (min_y, max_y) = (display.top, display.bottom - 1);
    (x.clamp(min_x, max_x), y.clamp(min_y, max_y))
}

/// boundtree: centre of the display containing `point`, if any
pub(crate) fn display_center(displays: &[RECT], point: (i32, i32)) -> Option<(i32, i32)> {
    displays
        .iter()
        .find(|d| is_within_dp_region(point, d))
        .map(|d| {
            (
                d.left + (d.right - d.left) / 2,
                d.top + (d.bottom - d.top) / 2,
            )
        })
}

/// boundtree: whether `window` covers all of `monitor`, i.e. the window is a
/// fullscreen app (borderless or exclusive) on that monitor.
pub(crate) fn covers_monitor(window: &RECT, monitor: &RECT) -> bool {
    window.left <= monitor.left
        && window.top <= monitor.top
        && window.right >= monitor.right
        && window.bottom >= monitor.bottom
}

/// boundtree: browsers and video players. Their fullscreen (video) must not
/// trap the cursor; only games should. `image_path` is the process image path.
pub(crate) fn is_media_player(image_path: &str) -> bool {
    const MEDIA: &[&str] = &[
        // browsers (Yandex Browser is browser.exe)
        "chrome",
        "msedge",
        "firefox",
        "opera",
        "brave",
        "vivaldi",
        "browser",
        "iexplore",
        "librewolf",
        "waterfox",
        "zen",
        "arc",
        "chromium",
        "thorium",
        "floorp",
        // video players and streaming apps
        "vlc",
        "mpv",
        "mpc-hc",
        "mpc-hc64",
        "mpc-be",
        "mpc-be64",
        "potplayer",
        "potplayer64",
        "potplayermini",
        "potplayermini64",
        "wmplayer",
        "video.ui",
        "microsoft.media.player",
        "kmplayer",
        "kmplayer64x",
        "gom",
        "smplayer",
        "plex",
        "plex htpc",
        "kodi",
        "stremio",
        "netflix",
        "telegram",
        "ayugram",
        // UWP apps (Netflix, Movies & TV) run inside this host window
        "applicationframehost",
    ];
    let name = image_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(image_path)
        .to_ascii_lowercase();
    let stem = name.strip_suffix(".exe").unwrap_or(&name);
    MEDIA.contains(&stem)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rect(left: i32, top: i32, right: i32, bottom: i32) -> RECT {
        RECT {
            left,
            top,
            right,
            bottom,
        }
    }

    #[test]
    fn center_of_the_display_the_point_is_on() {
        // primary 2560x1440, a 1920x1080 monitor to the right, set lower
        let displays = [rect(0, 0, 2560, 1440), rect(2560, 200, 4480, 1280)];
        assert_eq!(display_center(&displays, (2559, 700)), Some((1280, 720)));
        assert_eq!(display_center(&displays, (4479, 300)), Some((3520, 740)));
        // right of the primary but above the second monitor: on no display
        assert_eq!(display_center(&displays, (3000, 100)), None);
    }

    #[test]
    fn fullscreen_window_covers_monitor() {
        let monitor = rect(0, 0, 1920, 1080);
        assert!(covers_monitor(&rect(0, 0, 1920, 1080), &monitor));
        // exclusive-fullscreen windows sometimes overhang by a few pixels
        assert!(covers_monitor(&rect(-8, -8, 1928, 1088), &monitor));
    }

    #[test]
    fn maximized_or_small_window_does_not_cover_monitor() {
        let monitor = rect(0, 0, 1920, 1080);
        // maximized: taskbar stays visible
        assert!(!covers_monitor(&rect(0, 0, 1920, 1040), &monitor));
        assert!(!covers_monitor(&rect(100, 100, 800, 600), &monitor));
        // fullscreen on the other monitor
        assert!(!covers_monitor(&rect(1920, 0, 3840, 1080), &monitor));
    }

    #[test]
    fn media_players_are_recognized() {
        assert!(is_media_player(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe"
        ));
        assert!(is_media_player(
            r"C:\Users\x\AppData\Local\Yandex\YandexBrowser\Application\browser.exe"
        ));
        assert!(is_media_player(r"C:\Program Files\VideoLAN\VLC\VLC.EXE"));
        assert!(!is_media_player(
            r"D:\SteamLibrary\steamapps\common\ProjectZomboid\ProjectZomboid64.exe"
        ));
        assert!(!is_media_player(r"C:\Games\chrome-racer.exe"));
    }
}
