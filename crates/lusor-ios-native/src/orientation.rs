//! Interface orientation.
//!
//! The touch digitizer, and the frames SpringBoard reports for the Home and
//! lock screens, stay in the device's native portrait space. Screenshots and
//! app frames follow the interface. The session speaks the interface's space
//! only and converts at those two edges.

use idevice::springboardservices::InterfaceOrientation;

/// Which way the interface is turned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Orientation {
    /// Upright.
    #[default]
    Portrait,
    /// Turned by 180 degrees.
    PortraitUpsideDown,
    /// The device's native bottom edge is on the right.
    LandscapeRight,
    /// The device's native bottom edge is on the left.
    LandscapeLeft,
}

/// `x, y, width, height` in points.
pub(crate) type Rect = (f64, f64, f64, f64);

impl Orientation {
    pub(crate) fn from_device(o: InterfaceOrientation) -> Option<Self> {
        Some(match o {
            InterfaceOrientation::Portrait => Self::Portrait,
            InterfaceOrientation::PortraitUpsideDown => Self::PortraitUpsideDown,
            InterfaceOrientation::LandscapeRight => Self::LandscapeRight,
            InterfaceOrientation::LandscapeLeft => Self::LandscapeLeft,
            InterfaceOrientation::Unknown => return None,
        })
    }

    /// The interface's size on a screen of `native` size.
    pub(crate) fn size(self, native: (f64, f64)) -> (f64, f64) {
        match self {
            Self::Portrait | Self::PortraitUpsideDown => native,
            Self::LandscapeRight | Self::LandscapeLeft => (native.1, native.0),
        }
    }

    /// An interface point in the native space.
    pub(crate) fn to_native(self, native: (f64, f64), (x, y): (f64, f64)) -> (f64, f64) {
        let (w, h) = native;
        match self {
            Self::Portrait => (x, y),
            Self::PortraitUpsideDown => (w - x, h - y),
            Self::LandscapeRight => (w - y, x),
            Self::LandscapeLeft => (y, h - x),
        }
    }

    /// A native frame in the interface's space.
    pub(crate) fn turn_frame(self, native: (f64, f64), (x, y, w, h): Rect) -> Rect {
        let (sw, sh) = native;
        match self {
            Self::Portrait => (x, y, w, h),
            Self::PortraitUpsideDown => (sw - x - w, sh - y - h, w, h),
            Self::LandscapeRight => (y, sw - x - w, h, w),
            Self::LandscapeLeft => (sh - y - h, x, h, w),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IPAD: (f64, f64) = (820.0, 1180.0);

    #[test]
    fn frames_and_points_convert_back() {
        for o in [
            Orientation::Portrait,
            Orientation::PortraitUpsideDown,
            Orientation::LandscapeRight,
            Orientation::LandscapeLeft,
        ] {
            let native = (100.0, 300.0, 40.0, 20.0);
            let (x, y, w, h) = o.turn_frame(IPAD, native);
            let center = o.to_native(IPAD, (x + w / 2.0, y + h / 2.0));
            assert_eq!(center, (120.0, 310.0), "{o:?}");
        }
    }

    #[test]
    fn matches_a_recorded_ipad_lock_screen() {
        // The date line sits centred near the top of the landscape screen.
        let date = Orientation::LandscapeRight.turn_frame(IPAD, (724.0, 404.0, 36.0, 372.0));
        assert_eq!(date, (404.0, 60.0, 372.0, 36.0));
        assert_eq!(Orientation::LandscapeRight.size(IPAD), (1180.0, 820.0));
    }
}
