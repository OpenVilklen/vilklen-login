//! The login screen (a centred box, drawn with crossterm).

use crossterm::{
    cursor::{MoveTo, Show},
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute, queue,
    style::{Attribute, Color, Print, ResetColor, SetAttribute, SetForegroundColor},
    terminal::{self, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen},
};
use std::io::{self, Stdout, Write};
use std::time::Duration;

const BOX_W: u16 = 46;
const BOX_H: u16 = 11;
const MAX_FIELD: usize = 256;

#[derive(Clone, Copy, PartialEq)]
enum Field {
    User,
    Pass,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Power {
    Off,
    Reboot,
}

pub enum Action {
    Login { user: String, pass: Vec<u8> },
    Power(Power),
}

#[derive(Clone, Copy)]
enum Tone {
    Info,
    Error,
}

pub struct Ui {
    out: Stdout,
    title: String,
    host: String,
    user: String,
    pass: String,
    field: Field,
    msg: Option<(String, Tone)>,
    pending_power: Option<Power>,
}

fn hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: buffer is valid for its length.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut _, buf.len() - 1) };
    if rc != 0 {
        return "localhost".into();
    }
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn clock() -> String {
    // SAFETY: plain libc time conversion on local stack values.
    unsafe {
        let t = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        format!("{:02}:{:02}", tm.tm_hour, tm.tm_min)
    }
}

fn center(s: &str, w: usize) -> String {
    let n = s.chars().count();
    if n >= w {
        return s.chars().take(w).collect();
    }
    let left = (w - n) / 2;
    format!("{}{}{}", " ".repeat(left), s, " ".repeat(w - n - left))
}

fn wipe_string(s: &mut String) {
    // SAFETY: overwriting with 0 keeps the string valid UTF-8 (NUL is ASCII).
    unsafe { crate::pam::wipe(s.as_bytes_mut()) };
    s.clear();
}

impl Ui {
    pub fn new(title: &str) -> io::Result<Ui> {
        terminal::enable_raw_mode()?;
        let mut out = io::stdout();
        execute!(out, EnterAlternateScreen, Clear(ClearType::All))?;
        Ok(Ui {
            out,
            title: title.to_string(),
            host: hostname(),
            user: String::new(),
            pass: String::new(),
            field: Field::User,
            msg: None,
            pending_power: None,
        })
    }

    fn draw(&mut self) -> io::Result<()> {
        let (mut w, mut h) = terminal::size().unwrap_or((80, 24));
        if w == 0 || h == 0 {
            (w, h) = (80, 24); // serial consoles may not report a size
        }
        let bw = BOX_W.min(w);
        let x0 = (w - bw) / 2;
        let y0 = h.saturating_sub(BOX_H) / 2;
        let inner = bw.saturating_sub(2) as usize;
        let o = &mut self.out;

        let row = |o: &mut Stdout, y: u16, left: char, text: &str, right: char| -> io::Result<()> {
            queue!(o, MoveTo(x0, y0 + y), Print(left), Print(text), Print(right))
        };
        let blank = " ".repeat(inner);

        queue!(o, SetForegroundColor(Color::DarkGrey))?;
        row(o, 0, '╭', &"─".repeat(inner), '╮')?;
        for y in 1..BOX_H - 1 {
            row(o, y, '│', &blank, '│')?;
        }
        row(o, BOX_H - 1, '╰', &"─".repeat(inner), '╯')?;

        // Vilklen logo above the box, when there is room for it.
        let brand = self.title.starts_with("Vilklen");
        if brand && y0 >= 7 {
            const LOGO: [&str; 5] = ["██      ██", " ██    ██ ", "  ██  ██  ", "   ████   ", "    ██    "];
            for (i, line) in LOGO.iter().enumerate() {
                queue!(o, MoveTo((w.saturating_sub(10)) / 2, y0 - 6 + i as u16), SetForegroundColor(Color::Green), Print(line))?;
            }
        }

        // Title + subtitle
        queue!(
            o,
            MoveTo(x0 + 1, y0 + 1),
            SetForegroundColor(if brand { Color::Green } else { Color::Cyan }),
            SetAttribute(Attribute::Bold),
            Print(center(&self.title, inner)),
            SetAttribute(Attribute::Reset),
            MoveTo(x0 + 1, y0 + 2),
            SetForegroundColor(Color::DarkGrey),
            Print(center(&format!("{} · {}", self.host, clock()), inner)),
        )?;

        // Fields
        let label_w = 12usize; // " Username:  "
        let field_w = inner.saturating_sub(label_w + 2).max(4);
        let tail = |s: &str| -> String {
            let n = s.chars().count();
            s.chars().skip(n.saturating_sub(field_w - 1)).collect()
        };
        let masked: String = "•".repeat(self.pass.chars().count());
        let fields = [
            (4u16, " Username: ", tail(&self.user), Field::User),
            (5u16, " Password: ", tail(&masked), Field::Pass),
        ];
        let mut cursor = (x0 + 1, y0 + 4);
        for (y, label, text, f) in fields {
            let active = self.field == f;
            queue!(
                o,
                MoveTo(x0 + 1, y0 + y),
                SetForegroundColor(if active { Color::White } else { Color::DarkGrey }),
                SetAttribute(if active { Attribute::Bold } else { Attribute::NoBold }),
                Print(format!("{label:<label_w$}")),
                SetAttribute(Attribute::NoBold),
                SetForegroundColor(Color::White),
                SetAttribute(Attribute::Underlined),
                Print(format!("{text:<field_w$}")),
                SetAttribute(Attribute::NoUnderline),
            )?;
            if active {
                cursor = (x0 + 1 + label_w as u16 + text.chars().count() as u16, y0 + y);
            }
        }

        // Status message
        let (text, color) = match &self.msg {
            Some((m, Tone::Error)) => (m.as_str(), Color::Red),
            Some((m, Tone::Info)) => (m.as_str(), Color::Yellow),
            None => ("", Color::Reset),
        };
        queue!(o, MoveTo(x0 + 1, y0 + 7), SetForegroundColor(color), Print(center(text, inner)))?;

        // Hints
        queue!(
            o,
            MoveTo(x0 + 1, y0 + 9),
            SetForegroundColor(Color::DarkGrey),
            Print(center("Tab switch · F1 power off · F2 reboot", inner)),
            ResetColor,
            MoveTo(cursor.0, cursor.1),
            Show,
        )?;
        o.flush()
    }

    pub fn show_info(&mut self, text: &str) -> io::Result<()> {
        self.msg = Some((text.to_string(), Tone::Info));
        self.draw()
    }

    /// Show an error and reset the password field, ready for another try.
    pub fn fail(&mut self, text: &str) -> io::Result<()> {
        wipe_string(&mut self.pass);
        self.field = Field::Pass;
        self.msg = Some((text.to_string(), Tone::Error));
        while event::poll(Duration::from_millis(0))? {
            let _ = event::read()?; // drop keys typed during the failure delay
        }
        self.draw()
    }

    /// Block until the user submits a login or asks to power off / reboot.
    pub fn prompt(&mut self) -> io::Result<Action> {
        loop {
            self.draw()?;
            if !event::poll(Duration::from_secs(1))? {
                continue; // timeout: redraw to update the clock
            }
            match event::read()? {
                Event::Resize(..) => {
                    execute!(self.out, Clear(ClearType::All))?;
                }
                Event::Key(k) if k.kind != KeyEventKind::Release => {
                    if let Some(a) = self.on_key(k.code, k.modifiers) {
                        return Ok(a);
                    }
                }
                _ => {}
            }
        }
    }

    fn buf(&mut self) -> &mut String {
        match self.field {
            Field::User => &mut self.user,
            Field::Pass => &mut self.pass,
        }
    }

    fn on_key(&mut self, code: KeyCode, mods: KeyModifiers) -> Option<Action> {
        if !matches!(code, KeyCode::F(1) | KeyCode::F(2)) {
            self.pending_power = None;
        }
        match code {
            KeyCode::Char('u') if mods.contains(KeyModifiers::CONTROL) => wipe_string(self.buf()),
            KeyCode::Char(c) if !mods.contains(KeyModifiers::CONTROL) && !c.is_control() => {
                if self.buf().len() < MAX_FIELD {
                    self.msg = None;
                    self.buf().push(c);
                }
            }
            KeyCode::Backspace => {
                self.buf().pop();
            }
            KeyCode::Esc => {
                wipe_string(&mut self.pass);
                self.msg = None;
            }
            KeyCode::Tab | KeyCode::Down | KeyCode::Up | KeyCode::BackTab => {
                self.field = if self.field == Field::User { Field::Pass } else { Field::User };
            }
            KeyCode::Enter => {
                if self.field == Field::User {
                    if !self.user.is_empty() {
                        self.field = Field::Pass;
                    }
                } else if self.user.is_empty() {
                    self.field = Field::User;
                } else {
                    let pass = std::mem::take(&mut self.pass).into_bytes();
                    return Some(Action::Login { user: self.user.clone(), pass });
                }
            }
            KeyCode::F(n @ (1 | 2)) => {
                let want = if n == 1 { Power::Off } else { Power::Reboot };
                if self.pending_power == Some(want) {
                    return Some(Action::Power(want));
                }
                self.pending_power = Some(want);
                let what = if n == 1 { "power off" } else { "reboot" };
                self.msg = Some((format!("Press F{n} again to {what}"), Tone::Info));
            }
            _ => {}
        }
        None
    }
}

impl Drop for Ui {
    fn drop(&mut self) {
        wipe_string(&mut self.pass);
        let _ = execute!(self.out, ResetColor, Show, LeaveAlternateScreen);
        let _ = terminal::disable_raw_mode();
    }
}
