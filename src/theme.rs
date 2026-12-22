use ratatui::style::Color;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    #[default]
    Midnight,
    Nordic,
    Violet,
    Ember,
    Forest,
    Paper,
}

#[derive(Clone, Copy)]
pub struct Palette {
    pub bg: Color,
    pub bar: Color,
    pub text: Color,
    pub accent: Color,
    pub muted: Color,
    pub active: Color,
    pub notice: Color,
    group_hue: f64,
    light: bool,
}

impl Theme {
    pub const ALL: [Self; 6] = [
        Self::Midnight,
        Self::Nordic,
        Self::Violet,
        Self::Ember,
        Self::Forest,
        Self::Paper,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Midnight => "Midnight",
            Self::Nordic => "Nordic",
            Self::Violet => "Violet",
            Self::Ember => "Ember",
            Self::Forest => "Forest",
            Self::Paper => "Paper",
        }
    }

    pub fn palette(self) -> Palette {
        // Background, bars, text, accent, secondary text, selection and notices.
        let (colors, group_hue) = match self {
            Self::Midnight => (
                [
                    0x101722, 0x1a2638, 0xdce7f1, 0x5eead4, 0x92a6bd, 0x1e424c, 0xffe082,
                ],
                260.0,
            ),
            Self::Nordic => (
                [
                    0x222a37, 0x2e3849, 0xeaf2fa, 0x96d8ff, 0xb0c3d8, 0x374c63, 0xf7d794,
                ],
                130.0,
            ),
            Self::Violet => (
                [
                    0x1c172b, 0x2a2341, 0xf1eaff, 0xd9b4ff, 0xbcaed7, 0x45305c, 0xffcb82,
                ],
                305.0,
            ),
            Self::Ember => (
                [
                    0x211914, 0x352720, 0xffeedb, 0xffaf72, 0xcfb6a5, 0x513527, 0xffdb76,
                ],
                25.0,
            ),
            Self::Forest => (
                [
                    0x101f1b, 0x1c3029, 0xe4f3e9, 0x99e89f, 0xa2beaf, 0x274839, 0xfae086,
                ],
                80.0,
            ),
            Self::Paper => (
                [
                    0xf9f7f2, 0xece9e1, 0x232b36, 0x005a80, 0x515e6c, 0xd0e5ed, 0x8a4014,
                ],
                260.0,
            ),
        };
        let [bg, bar, text, accent, muted, active, notice] = colors.map(Color::from_u32);
        Palette {
            bg,
            bar,
            text,
            accent,
            muted,
            active,
            notice,
            group_hue,
            light: self == Self::Paper,
        }
    }
}

impl Palette {
    pub fn group(self, index: usize) -> Color {
        // Step by the golden angle to spread consecutive groups around the color wheel.
        let hue = (self.group_hue + index as f64 * 137.508).to_radians();
        let (base, range) = if self.light {
            (75.0, 46.0)
        } else {
            (197.0, 58.0)
        };
        let channel = |offset: f64| (base + range * (hue + offset).cos()).round() as u8;
        let third = std::f64::consts::TAU / 3.0;
        Color::Rgb(channel(0.0), channel(-third), channel(third))
    }
}
