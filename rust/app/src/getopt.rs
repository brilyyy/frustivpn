//! `getopt_long` as macOS (FreeBSD libc) implements it: argument permutation, unambiguous
//! abbreviations, and its exact messages on stderr (ADR-003).

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HasArg {
    No,
    Required,
    Optional,
}

/// What a long option does: return a letter (`Short`), set a flag, or return 0 (`Zero`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Short(char),
    Flag(u8),
    Zero,
}

pub struct LongOpt {
    pub name: &'static str,
    pub has_arg: HasArg,
    pub kind: Kind,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// A short option (or a long one that maps to a letter) with its argument.
    Opt(char, Option<String>),
    /// A long option that returns 0: index into the table.
    Long(usize, Option<String>),
    /// A long option that sets a flag: index into the table.
    Flag(usize),
    /// `?`: the message is already printed.
    Bad,
}

pub struct Getopt<'a> {
    args: &'a [String],
    short: &'a str,
    long: &'a [LongOpt],
    prog: String,
    optind: usize,
    /// Position inside a bundle of short options (`-vvq`).
    place: usize,
    nonopts: Vec<String>,
    done: bool,
    permute: bool,
    /// Where the last option argument sits in argv: (index, byte offset in the encoded text).
    pub optarg_at: Option<(usize, usize)>,
}

impl<'a> Getopt<'a> {
    /// `args` includes argv[0].
    pub fn new(args: &'a [String], short: &'a str, long: &'a [LongOpt]) -> Self {
        let prog = args
            .first()
            .map_or("", |a| a.rsplit('/').next().unwrap_or(a))
            .to_string();
        Getopt {
            args,
            short,
            long,
            prog,
            optind: 1,
            place: 0,
            nonopts: Vec::new(),
            done: false,
            permute: std::env::var_os("POSIXLY_CORRECT").is_none(),
            optarg_at: None,
        }
    }

    /// The operands left once `next` returned `None`.
    pub fn operands(&self) -> Vec<String> {
        let mut v = self.nonopts.clone();
        v.extend(
            self.args[self.optind.min(self.args.len())..]
                .iter()
                .cloned(),
        );
        v
    }

    fn warn(&self, msg: &str) {
        use std::io::Write;
        let line = format!("{}: {msg}\n", self.prog);
        let _ = std::io::stderr().write_all(&fortivpn_core::log::decode(&line));
    }

    /// `None` at the end of the options.
    pub fn next(&mut self) -> Option<Step> {
        if self.done {
            return None;
        }
        if self.place == 0 {
            loop {
                let Some(arg) = self.args.get(self.optind) else {
                    self.done = true;
                    return None;
                };
                if !arg.starts_with('-') || (arg == "-" && !self.short.contains('-')) {
                    if !self.permute {
                        self.done = true;
                        return None;
                    }
                    self.nonopts.push(arg.clone());
                    self.optind += 1;
                    continue;
                }
                if arg == "--" {
                    self.optind += 1;
                    self.done = true;
                    return None;
                }
                break;
            }
            if let Some(rest) = self.args[self.optind].strip_prefix("--") {
                let rest = rest.to_string();
                return Some(self.long_option(&rest));
            }
            self.place = 1;
        }
        Some(self.short_option())
    }

    fn short_option(&mut self) -> Step {
        let arg = &self.args[self.optind];
        // INFALLIBLE: `place` is inside the argument.
        let c = arg[self.place..].chars().next().unwrap();
        self.place += c.len_utf8();
        let at_end = self.place >= arg.len();
        let spec = self.short.find(c).filter(|_| c != ':');
        let Some(i) = spec else {
            if at_end {
                self.optind += 1;
                self.place = 0;
            }
            self.warn(&format!("invalid option -- {c}"));
            return Step::Bad;
        };
        let takes_arg = self.short[i + 1..].starts_with(':');
        if !takes_arg {
            if at_end {
                self.optind += 1;
                self.place = 0;
            }
            return Step::Opt(c, None);
        }
        let optarg = if !at_end {
            let a = self.args[self.optind][self.place..].to_string();
            self.optarg_at = Some((self.optind, self.place));
            self.optind += 1;
            Some(a)
        } else {
            self.optind += 1;
            match self.args.get(self.optind) {
                Some(a) => {
                    let a = a.clone();
                    self.optarg_at = Some((self.optind, 0));
                    self.optind += 1;
                    Some(a)
                }
                None => {
                    self.place = 0;
                    self.warn(&format!("option requires an argument -- {c}"));
                    return Step::Bad;
                }
            }
        };
        self.place = 0;
        Step::Opt(c, optarg)
    }

    /// `parse_long_options` of FreeBSD's getopt_long.c; `cur` is the text after `--`.
    fn long_option(&mut self, cur: &str) -> Step {
        self.optind += 1;
        let (name, has_equal) = match cur.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (cur, None),
        };
        let (mut found, mut exact, mut second_partial) = (None, false, false);
        for (i, o) in self.long.iter().enumerate() {
            if !o.name.starts_with(name) {
                continue;
            }
            if o.name.len() == name.len() {
                found = Some(i);
                exact = true;
                break;
            }
            match found {
                None => found = Some(i),
                Some(m) => {
                    let m = &self.long[m];
                    if o.has_arg != m.has_arg || o.kind != m.kind {
                        second_partial = true;
                    }
                }
            }
        }
        if !exact && second_partial {
            self.warn(&format!("option `--{name}' is ambiguous"));
            return Step::Bad;
        }
        let Some(m) = found else {
            self.warn(&format!("unrecognized option `--{cur}'"));
            return Step::Bad;
        };
        let o = &self.long[m];
        if o.has_arg == HasArg::No && has_equal.is_some() {
            self.warn(&format!("option `--{name}' doesn't allow an argument"));
            return Step::Bad;
        }
        let mut optarg = None;
        if o.has_arg != HasArg::No {
            if let Some(v) = has_equal {
                optarg = Some(v.to_string());
                self.optarg_at = Some((self.optind - 1, 2 + name.len() + 1));
            } else if o.has_arg == HasArg::Required {
                self.optarg_at = Some((self.optind, 0));
                optarg = self.args.get(self.optind).cloned();
                self.optind += 1;
            }
        }
        if o.has_arg == HasArg::Required && optarg.is_none() {
            self.warn(&format!("option `--{cur}' requires an argument"));
            self.optind -= 1;
            return Step::Bad;
        }
        match o.kind {
            Kind::Flag(_) => Step::Flag(m),
            Kind::Short(c) => Step::Opt(c, optarg),
            Kind::Zero => Step::Long(m, optarg),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LONG: &[LongOpt] = &[
        LongOpt {
            name: "help",
            has_arg: HasArg::No,
            kind: Kind::Short('h'),
        },
        LongOpt {
            name: "username",
            has_arg: HasArg::Required,
            kind: Kind::Short('u'),
        },
        LongOpt {
            name: "user-cert",
            has_arg: HasArg::Required,
            kind: Kind::Zero,
        },
        LongOpt {
            name: "saml-login",
            has_arg: HasArg::Optional,
            kind: Kind::Zero,
        },
        LongOpt {
            name: "no-dns",
            has_arg: HasArg::No,
            kind: Kind::Flag(1),
        },
    ];

    fn run(args: &[&str]) -> (Vec<Step>, Vec<String>) {
        let args: Vec<String> = std::iter::once("p")
            .chain(args.iter().copied())
            .map(String::from)
            .collect();
        let mut g = Getopt::new(&args, "hvu:c:", LONG);
        let mut steps = Vec::new();
        while let Some(s) = g.next() {
            let bad = s == Step::Bad;
            steps.push(s);
            if bad {
                break;
            }
        }
        (steps, g.operands())
    }

    #[test]
    fn permutes_and_bundles() {
        let (s, ops) = run(&[
            "host",
            "-vvu",
            "bob",
            "--saml-login",
            "x",
            "--no-dns",
            "--",
            "-h",
        ]);
        assert_eq!(
            s,
            [
                Step::Opt('v', None),
                Step::Opt('v', None),
                Step::Opt('u', Some("bob".into())),
                Step::Long(3, None),
                Step::Flag(4),
            ]
        );
        assert_eq!(ops, ["host", "x", "-h"]);
    }

    #[test]
    fn abbreviations() {
        assert_eq!(run(&["--user=a"]).0, [Step::Bad]); // username vs user-cert
        assert_eq!(run(&["--help"]).0, [Step::Opt('h', None)]);
        assert_eq!(run(&["--he"]).0, [Step::Opt('h', None)]);
        assert_eq!(
            run(&["--saml-login=9"]).0,
            [Step::Long(3, Some("9".into()))]
        );
        assert_eq!(run(&["--no-dns=1"]).0, [Step::Bad]);
        assert_eq!(run(&["-u"]).0, [Step::Bad]);
    }
}
