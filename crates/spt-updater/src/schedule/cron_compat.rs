//! Translate SPT's existing cron syntax into a canonical schedule for Croner.
//!
//! The parsers have different weekday numbering, aliases and validation. Parse
//! the legacy syntax first, then hand only checked numeric values to Croner.
use std::collections::BTreeSet;

use croner::{
    parser::{CronParser, Seconds, Year},
    Cron,
};
use jiff::{
    civil::{Date, DateTime},
    tz::TimeZone,
    Timestamp,
};
use nom::{
    branch::alt,
    character::complete::{alpha1, char, digit1, multispace0, one_of},
    combinator::{all_consuming, map, map_res, opt, value},
    multi::separated_list1,
    sequence::{delimited, separated_pair, tuple},
    IResult,
};

#[derive(Clone, Copy)]
enum Atom<'a> {
    Any,
    Number(u32),
    Name(&'a str),
    Range(u32, u32),
    NameRange(&'a str, &'a str),
}

#[derive(Clone, Copy)]
struct Field {
    min: u32,
    max: u32,
    names: &'static [&'static [&'static str]],
    sunday_one: bool,
}

impl Field {
    const fn new(min: u32, max: u32) -> Self {
        Self {
            min,
            max,
            names: &[],
            sunday_one: false,
        }
    }

    fn ordinal(self, name: &str) -> Option<u32> {
        self.names
            .iter()
            .position(|aliases| aliases.iter().any(|alias| alias.eq_ignore_ascii_case(name)))
            .and_then(|index| u32::try_from(index).ok())
            .map(|index| self.min + index)
    }

    fn normalize(self, specs: Vec<(Atom<'_>, Option<u32>)>) -> Result<BTreeSet<u32>, &'static str> {
        let mut values = BTreeSet::new();
        for (atom, step) in specs {
            let (lo, hi) = match atom {
                Atom::Any => (self.min, self.max),
                Atom::Number(n) => (n, if step.is_some() { self.max } else { n }),
                Atom::Range(lo, hi) => (lo, hi),
                Atom::Name(name) => {
                    let n = self.ordinal(name).ok_or("invalid cron name")?;
                    (n, n)
                }
                Atom::NameRange(lo, hi) => (
                    self.ordinal(lo).ok_or("invalid cron name")?,
                    self.ordinal(hi).ok_or("invalid cron name")?,
                ),
            };
            let step = step.unwrap_or(1) as usize;
            if lo < self.min || hi > self.max || lo > hi || step == 0 {
                return Err("invalid cron field range or step");
            }
            values.extend(
                (lo..=hi)
                    .step_by(step)
                    .map(|n| n - u32::from(self.sunday_one)),
            );
        }
        Ok(values)
    }

    fn render(self, values: &BTreeSet<u32>) -> String {
        let count = (self.max - self.min + 1) as usize;
        if values.len() == count {
            // Keep the historic year horizon even for an implicit wildcard.
            return if self.min == 1970 {
                "1970-2100".into()
            } else {
                "*".into()
            };
        }
        values
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",")
    }

    fn translate(self, specs: Specs<'_>) -> Result<String, &'static str> {
        self.normalize(specs).map(|values| self.render(&values))
    }
}

const MONTH: Field = Field {
    min: 1,
    max: 12,
    names: &[
        &["jan", "january"],
        &["feb", "february"],
        &["mar", "march"],
        &["apr", "april"],
        &["may"],
        &["jun", "june"],
        &["jul", "july"],
        &["aug", "august"],
        &["sep", "september"],
        &["oct", "october"],
        &["nov", "november"],
        &["dec", "december"],
    ],
    sunday_one: false,
};

const DAY_OF_WEEK: Field = Field {
    min: 1,
    max: 7,
    names: &[
        &["sun", "sunday"],
        &["mon", "monday"],
        &["tue", "tues", "tuesday"],
        &["wed", "wednesday"],
        &["thu", "thurs", "thursday"],
        &["fri", "friday"],
        &["sat", "saturday"],
    ],
    sunday_one: true,
};

fn number(input: &str) -> IResult<&str, u32> {
    map_res(delimited(multispace0, digit1, multispace0), str::parse)(input)
}

fn name(input: &str) -> IResult<&str, &str> {
    delimited(multispace0, alpha1, multispace0)(input)
}

fn atom(input: &str, question: bool) -> IResult<&str, Atom<'_>> {
    alt((
        value(Atom::Any, one_of(if question { "*?" } else { "*" })),
        map(separated_pair(number, char('-'), number), |(lo, hi)| {
            Atom::Range(lo, hi)
        }),
        map(number, Atom::Number),
        map(separated_pair(name, char('-'), name), |(lo, hi)| {
            Atom::NameRange(lo, hi)
        }),
    ))(input)
}

type Specs<'a> = Vec<(Atom<'a>, Option<u32>)>;

fn field(input: &str, question: bool) -> IResult<&str, Specs<'_>> {
    let standalone = |s| atom(s, question);
    delimited(
        multispace0,
        separated_list1(
            char(','),
            alt((
                map(
                    separated_pair(standalone, char('/'), number),
                    |(a, step)| (a, Some(step)),
                ),
                map(standalone, |a| (a, None)),
                map(name, |n| (Atom::Name(n), None)),
            )),
        ),
        multispace0,
    )(input)
}

fn either(input: &str) -> IResult<&str, Specs<'_>> {
    field(input, true)
}

fn ordinary(input: &str) -> IResult<&str, Specs<'_>> {
    field(input, false)
}

#[derive(Debug)]
pub(super) struct CronSchedule {
    pattern: Cron,
    day_of_month: BTreeSet<u32>,
}

impl CronSchedule {
    pub(super) fn next(&self, now: Timestamp, inclusive: bool) -> Option<Timestamp> {
        let start = if inclusive {
            now
        } else {
            // The old iterator's search begins at the second after 'now',
            // ignoring fractional seconds when deriving calendar bounds.
            Timestamp::from_second(now.as_second().checked_add(1)?).ok()?
        }
        .to_zoned_datetime(TimeZone::UTC);
        let first_year = (start.year().max(1970)..=2100).find(|year| {
            self.pattern
                .pattern
                .year_match(i32::from(*year))
                .unwrap_or(false)
        })?;
        let cursor = if start.year() == first_year {
            start
        } else {
            // Keep cron 0.12's initial lower bounds when the initial year is
            // excluded. It starts the first allowed year at the current month,
            // not at January. Do not silently enable formerly skipped one-shots.
            self.future_year_start(start.datetime(), first_year)?
                .to_zoned_datetime(TimeZone::UTC)
                .ok()?
        };
        self.pattern
            .find_next_occurrence(&cursor, true)
            .ok()
            .map(|zoned| zoned.timestamp())
    }

    fn future_year_start(&self, initial: DateTime, year: i16) -> Option<DateTime> {
        let pattern = &self.pattern.pattern;
        let month = u32::try_from(initial.month()).ok()?;
        let same_month = pattern.month_match(month).ok()?;
        let first = Date::new(year, initial.month(), 1).ok()?;
        let day = if same_month {
            initial.day().min(first.days_in_month())
        } else {
            1
        };
        let same_day = same_month
            && self
                .day_of_month
                .contains(&u32::try_from(initial.day()).ok()?);
        let hour = if same_day { initial.hour() } else { 0 };
        let same_hour = same_day && pattern.hour_match(u32::try_from(hour).ok()?).ok()?;
        let minute = if same_hour { initial.minute() } else { 0 };
        let same_minute = same_hour && pattern.minute_match(u32::try_from(minute).ok()?).ok()?;
        let second = if same_minute { initial.second() } else { 0 };
        DateTime::new(year, initial.month(), day, hour, minute, second, 0).ok()
    }
}

pub(super) fn parse(expression: &str) -> Result<CronSchedule, String> {
    let expression = expression.trim();
    let prepared;
    let expression = match expression {
        "@yearly" => "0 0 0 1 1 *",
        "@monthly" => "0 0 0 1 * *",
        "@weekly" => "0 0 0 * * 1",
        "@daily" => "0 0 0 * * *",
        "@hourly" => "0 0 * * * *",
        expr if expr.split_whitespace().count() == 5 => {
            prepared = format!("0 {expr}");
            &prepared
        }
        expr => expr,
    };
    let (_, (second, minute, hour, dom, month, dow, year)) = all_consuming(tuple((
        ordinary,
        ordinary,
        ordinary,
        either,
        ordinary,
        either,
        opt(ordinary),
    )))(expression)
    .map_err(|_| "invalid cron expression")?;

    let dom_field = Field::new(1, 31);
    let day_of_month = dom_field.normalize(dom)?;
    let fields = [
        Field::new(0, 59).translate(second)?,
        Field::new(0, 59).translate(minute)?,
        Field::new(0, 23).translate(hour)?,
        dom_field.render(&day_of_month),
        MONTH.translate(month)?,
        DAY_OF_WEEK.translate(dow)?,
        Field::new(1970, 2100).translate(year.unwrap_or_else(|| vec![(Atom::Any, None)]))?,
    ];
    let pattern = CronParser::builder()
        .seconds(Seconds::Required)
        .year(Year::Required)
        .dom_and_dow(true)
        .build()
        .parse(&fields.join(" "))
        .map_err(|err| err.to_string())?;
    Ok(CronSchedule {
        pattern,
        day_of_month,
    })
}
