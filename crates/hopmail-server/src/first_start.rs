//! The conversations before a server's first start on a volume: the one that makes it and its keys
//! (KEY.5), where the recovery key is shown once, and typed back before the volume can be used; and the
//! one that restores it from a backup (BAK.7).

use std::io::{self, IsTerminal as _, Write as _};
use std::sync::{Arc, Mutex, PoisonError};

use hopmail_core::secret::Zeroizing;
use hopmail_model::{Confirmation, SecretText, Time, VolumeStatus, Volumes};
use hopmail_store::{Backup, BackupCheck, Extent, Grade};
use rustix::termios::{LocalModes, OptionalActions, Termios};
use tokio::signal::unix::{SignalKind, signal};

use crate::store::Restores;

/// The person at the other end.
pub trait Terminal {
    /// Shows a line.
    fn show(&mut self, line: &str) -> io::Result<()>;
    /// Asks for a line that may be a key, so what's typed doesn't show. `None` once there are no more.
    fn ask(&mut self, prompt: &str) -> io::Result<Option<SecretText>>;
    /// The same, but what's typed shows.
    fn ask_openly(&mut self, prompt: &str) -> io::Result<Option<SecretText>>;
    /// Takes what was shown off the screen, where there is one.
    fn clear(&mut self) -> io::Result<()>;
}

/// The longest line taken: a recovery key is far shorter.
const LINE: usize = 1024;

/// This process's own terminal, or whatever stands in for it.
pub struct Console {
    /// `None` if nobody types: lines come from a pipe or a file.
    keyboard: Option<Arc<Keyboard>>,
}

impl Console {
    /// Takes the terminal for a conversation. From here on, and not only once a key is asked for,
    /// what's typed doesn't show: a container's log has all that its terminal shows, and a key may be
    /// pasted early. It's as it was once this is dropped, or a signal ends the process.
    pub fn take() -> io::Result<Self> {
        let stdin = rustix::stdio::stdin();
        if !rustix::termios::isatty(stdin) {
            return Ok(Self { keyboard: None });
        }
        let keyboard = Arc::new(Keyboard {
            as_found: rustix::termios::tcgetattr(stdin)?,
            turn: Mutex::new(()),
        });
        keyboard.clone().put_back_on_signals()?;
        keyboard.echo(false)?;
        let keyboard = Some(keyboard);
        Ok(Self { keyboard })
    }
}

impl Drop for Console {
    fn drop(&mut self) {
        if let Some(keyboard) = &self.keyboard {
            let _ = keyboard.echo(true);
        }
    }
}

/// The terminal that stdin is.
struct Keyboard {
    as_found: Termios,
    /// Held while the terminal is changed, and for good by what ends the process.
    turn: Mutex<()>,
}

impl Keyboard {
    /// Whether what's typed shows, if it did before. That a line ended does in any case.
    fn echo(&self, on: bool) -> io::Result<()> {
        let _turn = self.turn.lock().unwrap_or_else(PoisonError::into_inner);
        self.set(on)
    }

    fn set(&self, echo: bool) -> io::Result<()> {
        let mut modes = self.as_found.clone();
        if !echo {
            modes.local_modes.remove(LocalModes::ECHO);
            modes.local_modes.insert(LocalModes::ECHONL);
        }
        rustix::termios::tcsetattr(rustix::stdio::stdin(), OptionalActions::Now, &modes)?;
        Ok(())
    }

    /// Has a signal end the process only once the terminal is as it was. Nothing helps against
    /// `SIGKILL`. On a thread of its own, since whoever asks for a line blocks theirs.
    fn put_back_on_signals(self: Arc<Self>) -> io::Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()?;
        let signals = {
            let _inside = runtime.enter();
            [
                SignalKind::hangup(),
                SignalKind::interrupt(),
                SignalKind::quit(),
                SignalKind::terminate(),
            ]
            .map(|kind| signal(kind).map(|signal| (kind.as_raw_value(), signal)))
        };
        let mut waiting = Vec::new();
        for signal in signals {
            let (number, mut signal) = signal?;
            waiting.push(Box::pin(async move {
                signal.recv().await;
                number
            }));
        }
        let wait = move || {
            let (number, ..) = runtime.block_on(futures_util::future::select_all(waiting));
            let _turn = self.turn.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = self.set(true);
            // As a shell says that a signal ended something.
            std::process::exit(128 + number)
        };
        std::thread::Builder::new().spawn(wait)?;
        Ok(())
    }
}

/// Reads a line byte by byte, since the standard library's buffer would keep the key.
fn read_line(prompt: &str) -> io::Result<Option<SecretText>> {
    let mut out = io::stdout();
    write!(out, "{prompt}")?;
    out.flush()?;
    let mut line = Zeroizing::new(Vec::with_capacity(LINE));
    loop {
        let mut byte = [0];
        if rustix::io::read(rustix::stdio::stdin(), &mut byte)? == 0 {
            if line.is_empty() {
                return Ok(None);
            }
            break;
        }
        if byte[0] == b'\n' {
            break;
        }
        if line.len() == LINE {
            return Err(io::Error::other("the line is too long"));
        }
        line.push(byte[0]);
    }
    let text = std::str::from_utf8(&line).map_err(io::Error::other)?;
    Ok(Some(text.trim().into()))
}

impl Terminal for Console {
    fn show(&mut self, line: &str) -> io::Result<()> {
        writeln!(io::stdout(), "{line}")
    }

    fn ask(&mut self, prompt: &str) -> io::Result<Option<SecretText>> {
        read_line(prompt)
    }

    fn ask_openly(&mut self, prompt: &str) -> io::Result<Option<SecretText>> {
        let Some(keyboard) = &self.keyboard else {
            return read_line(prompt);
        };
        keyboard.echo(true)?;
        let line = read_line(prompt);
        keyboard.echo(false)?;
        line
    }

    fn clear(&mut self) -> io::Result<()> {
        let mut out = io::stdout();
        if out.is_terminal() {
            // What's scrolled out of sight as well.
            write!(out, "\x1b[2J\x1b[3J\x1b[H")?;
            out.flush()?;
        }
        Ok(())
    }
}

const GONE: &str = "the recovery key wasn't typed back, so the volume can't be used. Start \
     again: there will be another key, and the one you wrote down is worthless";

/// Makes the volume, unless it's there already, and has the recovery key typed back.
pub async fn converse(volumes: &dyn Volumes, terminal: &mut dyn Terminal) -> Result<(), String> {
    let store = |e: hopmail_model::Error| format!("the store: {e}");
    let io = |e: io::Error| format!("the terminal: {e}");
    if volumes.volume().await.map_err(store)? == VolumeStatus::Ready {
        return Err("the volume is there already and ready: nothing was changed".to_owned());
    }
    let key = volumes.create_volume().await.map_err(store)?;
    for line in [
        "This is the recovery key. It opens every backup if the root key is lost,",
        "and it is shown this once. Write it down, on paper:",
        "",
        key.expose(),
        "",
    ] {
        terminal.show(line).map_err(io)?;
    }
    drop(key);
    let ready = terminal.ask("Press Enter once it's written down. ");
    if ready.map_err(io)?.is_none() {
        return Err(GONE.to_owned());
    }
    terminal.clear().map_err(io)?;
    loop {
        let typed = terminal.ask("Type it back (it won't show): ").map_err(io)?;
        let typed = typed.ok_or(GONE)?;
        let answer = volumes.confirm_recovery_key(&typed).await.map_err(store)?;
        // Where there's no terminal to silence, it may be one that shows it all the same.
        terminal.clear().map_err(io)?;
        let said = match answer {
            Confirmation::Confirmed => {
                return terminal
                    .show("That's it. Keep it offline. The volume is ready.")
                    .map_err(io);
            }
            Confirmation::Mistyped => "There's a typing error in it. Once more.",
            Confirmation::Wrong => {
                "That's a recovery key, but of another volume. Type the one you were just shown."
            }
        };
        terminal.show(said).map_err(io)?;
    }
}

/// What the person said on the command line.
#[derive(Clone, Copy, Debug, Default)]
pub struct Restoring {
    /// Restore without what's damaged or missing.
    pub accept_damage: bool,
    /// Don't ask before anything is changed.
    pub yes: bool,
}

const AGAIN: &str = "if it had begun, no server opens the volume until `hopmail-server restore` has \
     run to its end. Run it again: it starts over, and loses nothing";

/// Restores the backup that was copied to the volume. Says what's wrong with it and what's in it
/// before anything is changed.
pub async fn restore(
    store: &dyn Restores,
    options: Restoring,
    terminal: &mut dyn Terminal,
) -> Result<(), String> {
    let io = |e: io::Error| format!("the terminal: {e}");
    terminal
        .show("Checking everything, which reads every message and changes nothing.")
        .map_err(io)?;
    let backup = check(store, terminal).await?;
    for line in described(&backup) {
        terminal.show(&line).map_err(io)?;
    }
    match backup.worst() {
        Some(Grade::Fatal) => {
            return Err("this can't be restored, and nothing was changed".to_owned());
        }
        Some(Grade::Lost) if !options.accept_damage => {
            return Err(
                "files are damaged or missing that have no other copy, and nothing was \
                 changed. Put them back from another backup and run this again. To restore the rest \
                 without them: `hopmail-server restore --accept-damage`"
                    .to_owned(),
            );
        }
        _ => {}
    }
    if !options.yes {
        for line in [
            "",
            "If this is a backup, go on. If it's the volume that a server used until now, don't:",
            "it needs no restore, and every client would have to load its mail again.",
        ] {
            terminal.show(line).map_err(io)?;
        }
        loop {
            let answer = terminal.ask_openly("Type `yes` to restore it: ");
            let answer = answer.map_err(io)?;
            match answer.as_ref().map(SecretText::expose) {
                // Whoever attaches to a container sees no prompt, and presses Enter to get one.
                Some("") => {}
                Some(yes) if yes.eq_ignore_ascii_case("yes") => break,
                _ => return Err("nothing was changed".to_owned()),
            }
        }
    }
    let restored = store.restore_backup(options.accept_damage).await;
    restored.map_err(|e| format!("the store: {e}. Its log says more; {AGAIN}"))?;
    let (accounts, messages) = (
        backup.accounts.len(),
        backup.accounts.iter().map(|a| a.messages).sum::<u64>(),
    );
    for line in [
        "",
        &format!("Restored: {accounts} account(s), {messages} message(s). Start the server."),
        "Whatever was revoked, suspended or changed after the backup is as it was before, app",
        "passwords too: do it again. Mail that arrived since isn't here, unless someone sends it again.",
    ] {
        terminal.show(line).map_err(io)?;
    }
    Ok(())
}

/// Has the backup checked, and asks for the recovery key if that takes it.
async fn check(store: &dyn Restores, terminal: &mut dyn Terminal) -> Result<Backup, String> {
    let says = |e: hopmail_model::Error| format!("the store: {e}. Nothing was changed");
    let io = |e: io::Error| format!("the terminal: {e}");
    let mut answer = store.check_backup(None).await.map_err(says)?;
    loop {
        let said = match answer {
            BackupCheck::Checked(backup) => return Ok(backup),
            BackupCheck::KeyNeeded => {
                "There's no root key at `server.root_key`. The recovery key yields it."
            }
            BackupCheck::Mistyped => "There's a typing error in it. Once more.",
            BackupCheck::WrongKey => "That's a recovery key, but of another volume.",
        };
        terminal.show(said).map_err(io)?;
        let typed = terminal
            .ask("Type the recovery key (it won't show): ")
            .map_err(io)?;
        let typed = typed.ok_or("no recovery key was typed. Nothing was changed")?;
        // Where there's no terminal to silence, it may be one that shows it all the same.
        terminal.clear().map_err(io)?;
        answer = store.check_backup(Some(&typed)).await.map_err(says)?;
    }
}

/// What's wrong with a backup, and then what's in it.
fn described(backup: &Backup) -> Vec<String> {
    let mut lines = Vec::new();
    if backup.resumed {
        lines.push("A restore of this was begun before, and not finished. It starts over.".into());
    }
    let grades = [
        (Grade::Harmless, "Nothing is lost by these. They're mended:"),
        (Grade::Lost, "These are lost:"),
        (Grade::Fatal, "These can't be restored:"),
    ];
    for (grade, title) in grades {
        let mut flaws = backup.flaws.iter().filter(|f| f.grade == grade).peekable();
        if flaws.peek().is_none() {
            continue;
        }
        lines.extend([String::new(), title.to_owned()]);
        lines.extend(flaws.map(|flaw| match &flaw.path {
            Some(path) => format!(
                "  {}: {}",
                plain(&path.to_string_lossy()),
                plain(&flaw.what)
            ),
            None => format!("  {}", plain(&flaw.what)),
        }));
        if grade == Grade::Lost && backup.unlisted > 0 {
            lines.push(format!("  and {} more", backup.unlisted));
        }
    }
    lines.extend([String::new(), "In this backup:".to_owned()]);
    lines.push(format!("  the server itself, {}", until(&backup.server)));
    let mut cut = backup.server.cut.is_some();
    for account in &backup.accounts {
        let (name, until) = (plain(&account.name), until(&account.journal));
        lines.push(format!(
            "  {name}: {} message(s), {until}",
            account.messages
        ));
        if let Some(behind) = account.behind {
            lines.push(format!(
                "    OLDER than the rest of this backup, which knows it up to commit {behind}"
            ));
        }
        cut |= account.journal.cut.is_some();
    }
    if cut {
        lines.push(
            "What was copied halfway was being written at that moment. Damage that cut a file short \
             looks the same."
                .to_owned(),
        );
    }
    lines
}

/// How far a journal goes.
fn until(journal: &Extent) -> String {
    let commit = journal.commit;
    let at = journal
        .time
        .map_or_else(|| "no time".to_owned(), written_time);
    let cut = journal
        .cut
        .map(|cut| format!(". After it, {cut} bytes that were copied halfway are cut off"));
    let cut = cut.unwrap_or_default();
    format!("last changed {at} in commit {commit}{cut}")
}

fn written_time(at: Time) -> String {
    use time::format_description::well_known::Rfc3339;
    let at = time::OffsetDateTime::from_unix_timestamp(at.0.div_euclid(1000));
    let at = at.ok().and_then(|at| at.format(&Rfc3339).ok());
    at.unwrap_or_else(|| "?".to_owned())
}

/// Without what would move a terminal's cursor.
fn plain(text: &str) -> String {
    let safe = |c: char| if c.is_control() { '\u{fffd}' } else { c };
    text.chars().map(safe).collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::VecDeque;
    use std::sync::Arc;

    use hopmail_model::memory::{FakeParser, MemoryStore};

    use super::*;

    /// What a person does when asked.
    pub(crate) enum Does {
        PressesEnter,
        TypesIt,
        Types(String),
    }

    #[derive(Default)]
    pub(crate) struct Person {
        does: VecDeque<Does>,
        screen: Vec<String>,
        /// What was on the screen when it was cleared.
        before: Vec<String>,
        noted: String,
        /// What was typed where it shows.
        shown: Vec<String>,
    }

    impl Terminal for Person {
        fn show(&mut self, line: &str) -> io::Result<()> {
            self.screen.push(line.to_owned());
            Ok(())
        }
        fn ask(&mut self, _: &str) -> io::Result<Option<SecretText>> {
            Ok(self.does.pop_front().map(|does| match does {
                Does::PressesEnter => {
                    self.noted = self.screen[3].clone();
                    "".into()
                }
                Does::TypesIt => self.noted.as_str().into(),
                Does::Types(text) => text.into(),
            }))
        }
        fn ask_openly(&mut self, prompt: &str) -> io::Result<Option<SecretText>> {
            let line = self.ask(prompt)?;
            self.shown
                .extend(line.iter().map(|line| line.expose().to_owned()));
            Ok(line)
        }
        fn clear(&mut self) -> io::Result<()> {
            self.before.append(&mut self.screen);
            Ok(())
        }
    }

    pub(crate) fn person(does: impl IntoIterator<Item = Does>) -> Person {
        Person {
            does: does.into_iter().collect(),
            ..Person::default()
        }
    }

    fn store() -> MemoryStore {
        MemoryStore::new(Arc::new(FakeParser))
    }

    #[tokio::test]
    async fn the_right_key_makes_it_ready() {
        let (store, mut person) = (store(), person([Does::PressesEnter, Does::TypesIt]));
        converse(&store, &mut person).await.unwrap();
        assert_eq!(store.volume().await, Ok(VolumeStatus::Ready));
        assert_ne!(person.noted, "");
        assert_eq!(person.shown, [""; 0]);
        assert!(
            !person.screen.contains(&person.noted),
            "the key is off the screen"
        );
        let again = converse(&store, &mut person).await;
        assert!(again.unwrap_err().contains("already"));
    }

    #[tokio::test]
    async fn a_typo_and_another_key_are_told_apart_and_asked_again() {
        let other = store().create_volume().await.unwrap();
        let store = store();
        let mut person = person([
            Does::PressesEnter,
            Does::Types("nonsense".into()),
            Does::Types(other.expose().to_owned()),
            Does::TypesIt,
        ]);
        converse(&store, &mut person).await.unwrap();
        assert_eq!(store.volume().await, Ok(VolumeStatus::Ready));
        let said = person.before.join("\n");
        let typo = said.find("typing error").unwrap();
        assert!(typo < said.find("another volume").unwrap(), "{said}");
    }

    #[tokio::test]
    async fn whoever_leaves_has_no_volume() {
        for does in [vec![], vec![Does::PressesEnter]] {
            let (store, mut person) = (store(), person(does));
            assert!(converse(&store, &mut person).await.is_err());
            assert_eq!(store.volume().await, Ok(VolumeStatus::Unconfirmed));
        }
    }

    /// A backup that's found to be like this, and whether it was restored without what's lost.
    struct Found(Backup, std::sync::Mutex<Option<bool>>);

    #[async_trait::async_trait]
    impl Restores for Found {
        async fn check_backup(&self, _: Option<&SecretText>) -> hopmail_model::Result<BackupCheck> {
            Ok(BackupCheck::Checked(self.0.clone()))
        }
        async fn restore_backup(&self, accept_loss: bool) -> hopmail_model::Result<()> {
            *self.1.lock().unwrap() = Some(accept_loss);
            Ok(())
        }
    }

    /// How a restore of `backup` ended, what the person read, and whether it was done.
    async fn restoring(
        backup: &Backup,
        accept_damage: bool,
        types: Option<&str>,
    ) -> (Result<(), String>, String, Option<bool>) {
        let found = Found(backup.clone(), std::sync::Mutex::default());
        let yes = types.is_none();
        let mut person = person(types.map(|text| Does::Types(text.to_owned())));
        let options = Restoring { accept_damage, yes };
        let ended = restore(&found, options, &mut person).await;
        let done = *found.1.lock().unwrap();
        (ended, person.screen.join("\n"), done)
    }

    /// BAK.7: a person hears what they'd lose before anything is changed.
    #[tokio::test]
    async fn a_restore_says_what_is_lost_first() {
        let account = hopmail_store::BackupAccount {
            id: hopmail_model::AccountId::from_bytes([1; 16]),
            name: "ada\x1b[2J".into(),
            messages: 12,
            journal: Extent {
                commit: 7,
                time: Some(Time(0)),
                cut: Some(300),
            },
            behind: Some(9),
        };
        let mut backup = Backup {
            accounts: vec![account],
            ..Backup::default()
        };
        let (ended, said, done) = restoring(&backup, false, Some("yes")).await;
        assert_eq!((ended, done), (Ok(()), Some(false)));
        for expected in [
            "ada\u{fffd}[2J: 12 message(s), last changed 1970-01-01T00:00:00Z in commit 7",
            "After it, 300 bytes that were copied halfway are cut off",
            "OLDER than the rest of this backup, which knows it up to commit 9",
            "Damage that cut a file short looks the same.",
        ] {
            assert!(said.contains(expected), "{expected}: {said}");
        }
        for types in ["", "no", "yes please"] {
            let (ended, _, done) = restoring(&backup, true, Some(types)).await;
            assert!(ended.is_err() && done.is_none(), "{types}");
        }

        backup.flaws.push(hopmail_store::Flaw {
            path: Some("/volume/object".into()),
            what: "it's missing".into(),
            grade: Grade::Lost,
        });
        backup.unlisted = 5;
        let (ended, said, done) = restoring(&backup, false, None).await;
        assert!(ended.unwrap_err().contains("--accept-damage"));
        assert!(said.contains("/volume/object: it's missing\n  and 5 more"));
        assert_eq!(done, None);
        let (ended, _, done) = restoring(&backup, true, None).await;
        assert_eq!((ended, done), (Ok(()), Some(true)));

        backup.flaws[0].grade = Grade::Fatal;
        let (ended, _, done) = restoring(&backup, true, None).await;
        assert!(ended.is_err() && done.is_none(), "nothing helps with that");
    }
}
