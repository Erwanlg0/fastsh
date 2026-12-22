//! UTC date builtins (`todate`, `fromdate`, `strftime`, `strptime`, `gmtime`).

use super::eval::{error, Stop};
use super::value::Value;

const DAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];
const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

// Howard Hinnant's civil-calendar algorithms.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// jq's broken-down time: [year, month0, mday, hour, min, sec, wday, yday].
struct Tm {
    year: i64,
    mon: i64,
    day: i64,
    hour: i64,
    min: i64,
    sec: f64,
}

impl Tm {
    fn from_seconds(t: f64) -> Result<Tm, Stop> {
        if !t.is_finite() || t.abs() > 1e14 {
            return error("time is out of range");
        }
        let whole = t.floor() as i64;
        let (year, m, day) = civil_from_days(whole.div_euclid(86400));
        let rem = whole.rem_euclid(86400);
        Ok(Tm {
            year,
            mon: m - 1,
            day,
            hour: rem / 3600,
            min: rem / 60 % 60,
            sec: (rem % 60) as f64 + (t - t.floor()),
        })
    }

    fn days(&self) -> i64 {
        let y = self.year + self.mon.div_euclid(12);
        days_from_civil(y, self.mon.rem_euclid(12) + 1, 1) + self.day - 1
    }

    fn seconds(&self) -> i64 {
        self.days() * 86400 + self.hour * 3600 + self.min * 60 + self.sec.floor() as i64
    }

    fn wday(&self) -> i64 {
        (self.days() + 4).rem_euclid(7)
    }

    fn yday(&self) -> i64 {
        self.days() - days_from_civil(self.year, 1, 1)
    }

    fn to_value(&self) -> Value {
        Value::arr(vec![
            Value::int(self.year),
            Value::int(self.mon),
            Value::int(self.day),
            Value::int(self.hour),
            Value::int(self.min),
            Value::num(self.sec),
            Value::int(self.wday()),
            Value::int(self.yday()),
        ])
    }

    fn from_value(v: &Value, who: &str) -> Result<Tm, Stop> {
        let bad = || format!("{who} requires parsed datetime inputs");
        let Value::Arr(a) = v else {
            return error(bad());
        };
        let field = |i: usize| match a.0.get(i) {
            Some(Value::Num(n)) if n.f().abs() < 1e9 => Ok(n.f()),
            None => Ok(if i == 2 { 1.0 } else { 0.0 }),
            _ => error(bad()),
        };
        Ok(Tm {
            year: field(0)? as i64,
            mon: field(1)? as i64,
            day: field(2)? as i64,
            hour: field(3)? as i64,
            min: field(4)? as i64,
            sec: field(5)?,
        })
    }
}

pub(crate) fn gmtime(t: f64) -> Result<Value, Stop> {
    Ok(Tm::from_seconds(t)?.to_value())
}

pub(crate) fn mktime(v: &Value) -> Result<f64, Stop> {
    Ok(Tm::from_value(v, "mktime")?.seconds() as f64)
}

pub(crate) fn strftime(input: &Value, fmt: &str) -> Result<String, Stop> {
    let tm = match input {
        Value::Num(n) => Tm::from_seconds(n.f())?,
        other => Tm::from_value(other, "strftime/1")?,
    };
    if fmt.len() > 1000 {
        return error("date format is too long");
    }
    let mut out = String::new();
    render(&tm, fmt, &mut out)?;
    Ok(out)
}

fn render(tm: &Tm, fmt: &str, out: &mut String) -> Result<(), Stop> {
    let mut chars = fmt.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let day = DAYS[tm.wday() as usize];
        let month = MONTHS[tm.mon.rem_euclid(12) as usize];
        let h12 = (tm.hour + 11).rem_euclid(12) + 1;
        match chars.next() {
            Some('Y') => out.push_str(&tm.year.to_string()),
            Some('y') => out.push_str(&format!("{:02}", tm.year.rem_euclid(100))),
            Some('m') => out.push_str(&format!("{:02}", tm.mon + 1)),
            Some('d') => out.push_str(&format!("{:02}", tm.day)),
            Some('e') => out.push_str(&format!("{:2}", tm.day)),
            Some('H') => out.push_str(&format!("{:02}", tm.hour)),
            Some('I') => out.push_str(&format!("{h12:02}")),
            Some('M') => out.push_str(&format!("{:02}", tm.min)),
            Some('S') => out.push_str(&format!("{:02}", tm.sec.floor() as i64)),
            Some('p') => out.push_str(if tm.hour < 12 { "AM" } else { "PM" }),
            Some('j') => out.push_str(&format!("{:03}", tm.yday() + 1)),
            Some('a') => out.push_str(&day[..3]),
            Some('A') => out.push_str(day),
            Some('b' | 'h') => out.push_str(&month[..3]),
            Some('B') => out.push_str(month),
            Some('F') => render(tm, "%Y-%m-%d", out)?,
            Some('D') => render(tm, "%m/%d/%y", out)?,
            Some('T') => render(tm, "%H:%M:%S", out)?,
            Some('R') => render(tm, "%H:%M", out)?,
            Some('s') => out.push_str(&tm.seconds().to_string()),
            Some('Z') => out.push_str("GMT"),
            Some('z') => out.push_str("+0000"),
            Some('%') => out.push('%'),
            other => {
                return Err(Stop::Unsupported(format!(
                    "date format %{}",
                    other.map(String::from).unwrap_or_default()
                )))
            }
        }
    }
    Ok(())
}

pub(crate) fn strptime(text: &str, fmt: &str) -> Result<Value, Stop> {
    let mismatch = || format!("date \"{text}\" does not match format \"{fmt}\"");
    let mut tm = Tm {
        year: 1900,
        mon: 0,
        day: 1,
        hour: 0,
        min: 0,
        sec: 0.0,
    };
    let mut rest = text;
    let mut chars = fmt.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            match rest.strip_prefix(c) {
                Some(r) => rest = r,
                None => return error(mismatch()),
            }
            continue;
        }
        let spec = chars.next().unwrap_or(' ');
        let mut number = |width: usize| -> Result<i64, Stop> {
            let n = rest
                .bytes()
                .take(width)
                .take_while(u8::is_ascii_digit)
                .count();
            let v = rest[..n]
                .parse()
                .map_err(|_| ())
                .or_else(|()| error(mismatch()))?;
            rest = &rest[n..];
            Ok(v)
        };
        match spec {
            'Y' => tm.year = number(4)?,
            'm' => tm.mon = number(2)? - 1,
            'd' => tm.day = number(2)?,
            'H' => tm.hour = number(2)?,
            'M' => tm.min = number(2)?,
            'S' => tm.sec = number(2)? as f64,
            'Z' | 'z' => {
                let n = rest
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b':'))
                    .count();
                rest = &rest[n..];
            }
            '%' => match rest.strip_prefix('%') {
                Some(r) => rest = r,
                None => return error(mismatch()),
            },
            other => return Err(Stop::Unsupported(format!("strptime format %{other}"))),
        }
    }
    if !rest.is_empty() {
        return error(mismatch());
    }
    Ok(tm.to_value())
}
