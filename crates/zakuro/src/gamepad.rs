//! game controllers, any the system knows, read through gilrs, and the
//! Switch's Pro Controller on macOS and Windows read from its reports, see
//! pro_controller.

use std::collections::HashMap;
use gilrs::{Axis, Button, EventType, Gamepad, Gilrs};
use gilrs::ev::Code;
use zakuro_core::services::hid::{InputState, PadState};

use crate::pro_controller::{is_pro_controller, Controllers, Report};
use crate::settings::{PadButtons, PedalAxisRange, WheelSettings};

/// gilrs panics when Gamepad::is_pressed receives Button::Unknown. HID wheels
/// commonly expose extra, unmapped controls, so discard that sentinel at the boundary.
fn supported_button(button: Button) -> Option<Button> {
    (button != Button::Unknown).then_some(button)
}

/// how far a stick has to lean before it counts, some rest a little off
/// center.
const DEADZONE: f32 = 0.15;

/// An axis movement captured from a physical controller or wheel.
#[derive(Debug, Clone)]
pub struct AxisInput {
    pub device_id: [u8; 16],
    pub device_name: String,
    pub code: Code,
}

/// A pressed HID button that has no standard gilrs mapping.
#[derive(Debug, Clone)]
pub struct RawButtonInput {
    pub device_id: [u8; 16],
    pub device_name: String,
    pub code: Code,
}

/// An unmapped axis direction suitable for a digital button binding.
#[derive(Debug, Clone)]
pub struct RawAxisInput {
    pub device_id: [u8; 16],
    pub device_name: String,
    pub code: Code,
    pub direction: i8,
}

pub struct Gamepads {
    /// none when the system could not be asked for controllers.
    gilrs: Option<Gilrs>,
    buttons: PadButtons,
    axis_event: Option<AxisInput>,
    /// Most recent pressed control gilrs could not map to a standard button.
    button_event: Option<RawButtonInput>,
    /// Latest unmapped axis direction suitable for a digital binding.
    raw_axis_event: Option<RawAxisInput>,
    /// Pro Controllers read from their own reports, on macOS and Windows.
    pro: Controllers,
    /// the buttons they held at the last poll, to tell the ones pressed
    /// since.
    pro_held: Vec<Button>,
    /// Learned rest value for each wheel pedal axis, so Auto works for axes
    /// that rest at -1, 0, or +1 and press toward the opposite end.
    pedal_rest: HashMap<([u8; 16], Code), Option<f32>>,
}

/// whether gilrs's reading of a controller is left out, a Pro Controller's
/// while one is read from its reports.
fn left_out(pad: &Gamepad, reports: &[std::sync::Arc<Report>]) -> bool {
    !reports.is_empty() && is_pro_controller(pad.vendor_id(), pad.product_id(), pad.name())
}

impl Gamepads {
    pub fn new(buttons: PadButtons) -> Gamepads {
        Gamepads {
            // On Windows, gilrs uses Windows Gaming Input by default. WGI
            // needs a focused window associated with this process, but the
            // App is built before winit creates its window. Initialize gilrs
            // from the window's Focused(true) event instead.
            gilrs: None,
            buttons,
            axis_event: None,
            button_event: None,
            raw_axis_event: None,
            pro: Controllers::new(),
            pro_held: Vec::new(),
            pedal_rest: HashMap::new(),
        }
    }

    /// initializes gilrs after the application's window has focus.
    /// a failed initialization can be retried on the next focus event.
    pub fn initialize(&mut self) {
        if self.gilrs.is_some() {
            return;
        }
        match Gilrs::new() {
            Ok(gilrs) => {
                for (_, pad) in gilrs.gamepads() {
                    log::info!("controller already connected, {}", pad.name());
                }
                log::info!("controller input initialized");
                self.gilrs = Some(gilrs);
            }
            Err(error) => log::warn!("controllers are not available, {error}"),
        }
    }

    pub fn set_buttons(&mut self, buttons: PadButtons) {
        self.buttons = buttons;
    }

    /// takes in what the controllers did since the last call, and returns the
    /// buttons pressed meanwhile.
    pub fn poll(&mut self) -> Vec<Button> {
        let mut pressed = Vec::new();
        self.axis_event = None;
        self.button_event = None;
        self.raw_axis_event = None;
        let reports = self.pro.reports();
        if let Some(gilrs) = &mut self.gilrs {
            while let Some(event) = gilrs.next_event() {
                match event.event {
                    EventType::ButtonPressed(button, code) if !left_out(&gilrs.gamepad(event.id), &reports) => {
                        let pad = gilrs.gamepad(event.id);
                        if let Some(button) = supported_button(button) {
                            pressed.push(button);
                        } else {
                            // Keep the raw device code so unmapped wheel controls can still bind.
                            self.button_event = Some(RawButtonInput {
                                device_id: pad.uuid(),
                                device_name: pad.name().to_owned(),
                                code,
                            });
                        }
                    },
                    EventType::AxisChanged(axis, value, code) => {
                        let pad = gilrs.gamepad(event.id);
                        if !left_out(&pad, &reports) {
                            // An unclassified HID axis may be a wheel's hat switch.
                            // Capture a deliberate direction as a digital binding.
                            if matches!(axis, Axis::Unknown | Axis::DPadX | Axis::DPadY)
                                && value.abs() >= 0.50
                            {
                                self.raw_axis_event = Some(RawAxisInput {
                                    device_id: pad.uuid(),
                                    device_name: pad.name().to_owned(),
                                    code,
                                    direction: if value >= 0.0 { 1 } else { -1 },
                                });
                            }
                            // Keep native axis codes so wheels with unmapped steering
                            // and pedal axes can still be configured.
                            if value.abs() >= 0.20 {
                                self.axis_event = Some(AxisInput {
                                    device_id: pad.uuid(),
                                    device_name: pad.name().to_owned(),
                                    code,
                                });
                            }
                        }
                    }
                    EventType::Connected => {
                        log::info!("controller connected, {}", gilrs.gamepad(event.id).name());
                    }
                    EventType::Disconnected => log::info!("controller disconnected"),
                    _ => {}
                }
            }
        }
        let held: Vec<Button> = reports.iter()
            .flat_map(|report| report.buttons.iter().copied())
            .filter_map(supported_button)
            .collect();
        pressed.extend(held.iter().filter(|button| !self.pro_held.contains(button)));
        self.pro_held = held;
        pressed
    }

    pub fn take_axis(&mut self) -> Option<AxisInput> {
        self.axis_event.take()
    }

    /// Takes the most recent raw button press, if one arrived this poll.
    pub fn take_raw_button(&mut self) -> Option<RawButtonInput> {
        self.button_event.take()
    }

    /// Takes an unknown axis direction pressed this poll.
    pub fn take_raw_axis(&mut self) -> Option<RawAxisInput> {
        self.raw_axis_event.take()
    }

    /// whether a controller holds button down.
    pub fn holding(&self, button: Button) -> bool {
        let Some(button) = supported_button(button) else {
            return false;
        };
        let reports = self.pro.reports();
        reports.iter().any(|report| report.buttons.contains(&button))
            || self.gilrs.as_ref().is_some_and(|gilrs| {
                gilrs.gamepads().any(|(_, pad)| !left_out(&pad, &reports) && pad.is_pressed(button))
            })
    }

    /// what the controllers hold down, over what the keyboard does.
    pub fn apply(&mut self, mut state: InputState, wheel: &WheelSettings) -> InputState {
        let reports = self.pro.reports();
        for report in &reports {
            for (button, bound) in self.buttons.map() {
                if supported_button(bound).is_some() && report.buttons.contains(&bound) {
                    state.buttons.set(button, true);
                }
            }
            sticks(&mut state, report.left, report.right);
        }
        let Some(gilrs) = &self.gilrs else { return state };
        for (_, pad) in gilrs.gamepads() {
            if left_out(&pad, &reports) {
                continue;
            }
            for (button, bound) in self.buttons.map() {
                if let Some(bound) = supported_button(bound) {
                    if pad.is_pressed(bound) {
                        state.buttons.set(button, true);
                    }
                }
            }
            // Raw codes are per-device, and work for controls with no SDL mapping.
            for binding in &self.buttons.raw {
                if binding.device_id != pad.uuid() {
                    continue;
                }
                let active = match binding.axis_direction {
                    Some(direction) => raw_axis_pressed(pad.state().value(binding.code), direction),
                    None => pad.state().is_pressed(binding.code),
                };
                if active {
                    state.buttons.set(binding.key.state(), true);
                }
            }
            // the d-pad of some controllers is a pair of axes
            let dpad = [
                (PadState::RIGHT, pad.value(Axis::DPadX) > 0.5),
                (PadState::LEFT, pad.value(Axis::DPadX) < -0.5),
                (PadState::UP, pad.value(Axis::DPadY) > 0.5),
                (PadState::DOWN, pad.value(Axis::DPadY) < -0.5),
            ];
            for (button, held) in dpad {
                if held {
                    state.buttons.set(button, true);
                }
            }
            let left = [pad.value(Axis::LeftStickX), pad.value(Axis::LeftStickY)];
            let right = [pad.value(Axis::RightStickX), pad.value(Axis::RightStickY)];
            sticks(&mut state, left, right);

            if wheel.enabled {
                apply_wheel(&mut state, &pad, wheel, &mut self.pedal_rest);
            }
        }
        state
    }
}

fn raw_axis_pressed(value: f32, direction: i8) -> bool {
    value.clamp(-1.0, 1.0) * f32::from(direction.signum()) >= 0.5
}

fn pedal_value(raw: f32, range: PedalAxisRange, rest: &mut Option<f32>, inverted: bool) -> f32 {
    let raw = raw.clamp(-1.0, 1.0);
    // Inversion flips the axis before the range maps rest to zero, so an
    // inverted pedal does not read as pressed while it rests.
    let raw = if inverted { -raw } else { raw };
    match range {
        PedalAxisRange::Auto => {
            let center = *rest.get_or_insert(raw);
            let press = if center > 0.2 {
                (center - raw) / (center + 1.0)
            } else if center < -0.2 {
                (raw - center) / (1.0 - center)
            } else {
                raw.abs()
            };
            press.clamp(0.0, 1.0)
        }
        PedalAxisRange::ZeroToOne => raw.max(0.0),
        PedalAxisRange::Bipolar => (raw + 1.0) * 0.5,
        PedalAxisRange::ZeroToNegativeOne => (-raw).max(0.0),
    }
}

fn apply_wheel(
    state: &mut InputState,
    pad: &Gamepad,
    wheel: &WheelSettings,
    pedal_rest: &mut HashMap<([u8; 16], Code), Option<f32>>,
) {
    let device_id = pad.uuid();
    let uses_device = |specific: Option<&[u8; 16]>| {
        specific.or(wheel.device_id.as_ref()) == Some(&device_id)
    };

    if uses_device(wheel.steering_device_id.as_ref()) {
        if let Some(code) = wheel.steering {
            let mut value = pad.state().value(code).clamp(-1.0, 1.0);
            if wheel.steering_inverted {
                value = -value;
            }
            let deadzone = f32::from(wheel.steering_deadzone.min(35)) / 100.0;
            let magnitude = value.abs();
            state.circle_x = if magnitude <= deadzone {
                0.0
            } else {
                value.signum() * ((magnitude - deadzone) / (1.0 - deadzone)).clamp(0.0, 1.0)
            };
        }
    }

    let mut pedal_pressed = |code: Option<Code>, inverted: bool| -> bool {
        let Some(code) = code else { return false };
        // Wait for real axis data before learning the rest value. A missing
        // axis must not look pressed through a range's default zero value.
        let Some(data) = pad.state().axis_data(code) else { return false };
        let raw = data.value();
        let rest = pedal_rest.entry((device_id, code)).or_insert(None);
        pedal_value(raw, wheel.pedal_axis_range, rest, inverted) >= 0.5
    };
    if uses_device(wheel.accelerator_device_id.as_ref())
        && pedal_pressed(wheel.accelerator, wheel.accelerator_inverted)
    {
        state.buttons.insert(PadState::A);
    }
    if uses_device(wheel.brake_device_id.as_ref())
        && pedal_pressed(wheel.brake, wheel.brake_inverted)
    {
        state.buttons.insert(PadState::B);
    }
}

/// the left stick is the circle pad and the right one the C-stick, up
/// positive as the console has it, each once it leans past the deadzone.
fn deadzone_pair([x, y]: [f32; 2]) -> Option<[f32; 2]> {
    let x = x.clamp(-1.0, 1.0);
    let y = y.clamp(-1.0, 1.0);
    let magnitude = x.hypot(y);
    if magnitude <= DEADZONE {
        return None;
    }
    let scaled = ((magnitude - DEADZONE) / (1.0 - DEADZONE)).min(1.0);
    let factor = scaled / magnitude;
    Some([x * factor, y * factor])
}

fn sticks(state: &mut InputState, [x, y]: [f32; 2], [cx, cy]: [f32; 2]) {
    if let Some([x, y]) = deadzone_pair([x, y]) {
        state.circle_x = x;
        state.circle_y = y;
    }
    if let Some([cx, cy]) = deadzone_pair([cx, cy]) {
        state.c_stick_x = cx;
        state.c_stick_y = cy;
    }
}

/// a controller button as a person would call it.
pub fn button_name(button: Button) -> &'static str {
    match button {
        Button::South => "Bottom face",
        Button::East => "Right face",
        Button::North => "Top face",
        Button::West => "Left face",
        Button::LeftTrigger => "LB / L1",
        Button::RightTrigger => "RB / R1",
        Button::LeftTrigger2 => "LT / L2",
        Button::RightTrigger2 => "RT / R2",
        Button::Select => "Back / Select",
        Button::Start => "Start",
        Button::Mode => "Home",
        Button::LeftThumb => "Left stick",
        Button::RightThumb => "Right stick",
        Button::DPadUp => "D-pad up",
        Button::DPadDown => "D-pad down",
        Button::DPadLeft => "D-pad left",
        Button::DPadRight => "D-pad right",
        Button::C => "C",
        Button::Z => "Z",
        Button::Unknown => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// with no controller, or no way to ask for one, the keyboard's input
    /// goes through as it was.
    #[test]
    fn radial_deadzone_filters_jitter_and_preserves_full_travel() {
        assert_eq!(deadzone_pair([0.10, 0.0]), None);
        let half = deadzone_pair([0.575, 0.0]).unwrap();
        assert!((half[0] - 0.5).abs() < 0.001);
        let full = deadzone_pair([1.0, 0.0]).unwrap();
        assert!((full[0] - 1.0).abs() < 0.001);
    }

    #[test]
    fn unmapped_hid_buttons_are_ignored_instead_of_reaching_gilrs_assertions() {
        assert_eq!(supported_button(Button::Unknown), None);
        assert_eq!(supported_button(Button::South), Some(Button::South));
    }

    #[test]
    fn raw_hat_axis_binding_observes_its_selected_direction_only() {
        assert!(raw_axis_pressed(0.9, 1));
        assert!(!raw_axis_pressed(-0.9, 1));
        assert!(raw_axis_pressed(-0.9, -1));
        assert!(!raw_axis_pressed(0.2, 1));
    }

    #[test]
    fn automatic_pedals_learn_rest_at_either_end_and_center() {
        let mut rest = None;
        assert_eq!(pedal_value(1.0, PedalAxisRange::Auto, &mut rest, false), 0.0);
        assert_eq!(rest, Some(1.0));
        assert_eq!(pedal_value(0.0, PedalAxisRange::Auto, &mut rest, false), 0.5);
        assert_eq!(pedal_value(-1.0, PedalAxisRange::Auto, &mut rest, false), 1.0);

        let mut rest = None;
        assert_eq!(pedal_value(-1.0, PedalAxisRange::Auto, &mut rest, false), 0.0);
        assert_eq!(pedal_value(0.0, PedalAxisRange::Auto, &mut rest, false), 0.5);
        assert_eq!(pedal_value(1.0, PedalAxisRange::Auto, &mut rest, false), 1.0);

        let mut rest = None;
        assert_eq!(pedal_value(0.0, PedalAxisRange::Auto, &mut rest, false), 0.0);
        assert_eq!(pedal_value(-0.25, PedalAxisRange::Auto, &mut rest, false), 0.25);
        assert_eq!(pedal_value(0.25, PedalAxisRange::Auto, &mut rest, false), 0.25);
        assert_eq!(pedal_value(1.0, PedalAxisRange::Auto, &mut rest, false), 1.0);
    }

    #[test]
    fn bipolar_pedals_require_the_explicit_bipolar_range() {
        assert_eq!(pedal_value(-1.0, PedalAxisRange::Bipolar, &mut None, false), 0.0);
        assert_eq!(pedal_value(0.0, PedalAxisRange::Bipolar, &mut None, false), 0.5);
        assert_eq!(pedal_value(1.0, PedalAxisRange::Bipolar, &mut None, false), 1.0);
    }

    #[test]
    fn reverse_polarity_pedals_have_an_explicit_range() {
        assert_eq!(pedal_value(0.0, PedalAxisRange::ZeroToNegativeOne, &mut None, false), 0.0);
        assert_eq!(pedal_value(-1.0, PedalAxisRange::ZeroToNegativeOne, &mut None, false), 1.0);
    }

    #[test]
    fn inverted_pedals_flip_the_axis_before_range_mapping() {
        assert_eq!(pedal_value(1.0, PedalAxisRange::Bipolar, &mut None, true), 0.0);
        assert_eq!(pedal_value(-1.0, PedalAxisRange::Bipolar, &mut None, true), 1.0);
        assert_eq!(pedal_value(0.0, PedalAxisRange::ZeroToOne, &mut None, true), 0.0);
        assert_eq!(pedal_value(-1.0, PedalAxisRange::ZeroToOne, &mut None, true), 1.0);
        let mut rest = None;
        assert_eq!(pedal_value(1.0, PedalAxisRange::Auto, &mut rest, true), 0.0);
        assert_eq!(pedal_value(-1.0, PedalAxisRange::Auto, &mut rest, true), 1.0);
    }

    #[test]
    fn controller_backend_is_deferred_until_the_window_has_focus() {
        let gamepads = Gamepads::new(PadButtons::default());
        assert!(gamepads.gilrs.is_none());
    }

    #[test]
    fn no_controller_leaves_the_keyboard_alone() {
        let mut gamepads = Gamepads::new(PadButtons::default());
        if gamepads.gilrs.as_ref().is_some_and(|gilrs| gilrs.gamepads().next().is_some()) {
            return;
        }
        let state = InputState { buttons: PadState::A, circle_x: 1.0, circle_y: 0.0, touch: Some((1, 2)), ..InputState::default() };
        let applied = gamepads.apply(state, &WheelSettings::default());
        assert_eq!(applied.buttons, PadState::A);
        assert_eq!((applied.circle_x, applied.circle_y, applied.touch), (1.0, 0.0, Some((1, 2))));
    }
}
