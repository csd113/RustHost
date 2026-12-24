//! Scrolling for pages that can be taller than the terminal.

/// A scroll offset in terminal rows, corrected each time the page is drawn so
/// it is always valid for the current content and window size.
#[derive(Debug, Clone, Copy, Default)]
pub struct Viewport {
    offset: usize,
}

impl Viewport {
    pub const fn up(&mut self) {
        self.offset = self.offset.saturating_sub(1);
    }

    pub const fn down(&mut self) {
        self.offset = self.offset.saturating_add(1);
    }

    /// Scroll as little as possible to show `row` in a window of `rows`.
    pub const fn reveal(&mut self, row: usize, rows: usize) {
        let first = row.saturating_add(1).saturating_sub(rows);
        if self.offset > row {
            self.offset = row;
        } else if self.offset < first {
            self.offset = first;
        }
    }

    /// Fit `body` above an always-visible `footer` in a `size` (columns, rows)
    /// window. The result never ends in a line break, which would scroll a
    /// full window.
    pub fn compose(&mut self, body: &str, footer: &str, size: (u16, u16)) -> String {
        let columns = usize::from(size.0).max(1);
        let rows = usize::from(size.1).max(1);
        let footer = wrap(footer, columns);
        let body = wrap(body, columns);
        let space = rows.saturating_sub(footer.len());
        self.offset = self.offset.min(body.len().saturating_sub(space));
        body.into_iter()
            .skip(self.offset)
            .take(space)
            .chain(footer.into_iter().take(rows))
            .collect::<Vec<_>>()
            .join("\r\n")
    }
}

/// Split text into terminal rows, counting only visible characters. A row that
/// starts inside a style repeats it, so scrolling cannot lose or leak color.
fn wrap(text: &str, columns: usize) -> Vec<String> {
    const RESET: &str = "\x1b[0m";
    let mut rows = Vec::new();
    let mut style = String::new();
    for line in text.lines() {
        let mut row = style.clone();
        let mut width = 0usize;
        let mut chars = line.chars();
        while let Some(ch) = chars.next() {
            if ch == '\x1b' {
                let mut sequence = String::from(ch);
                for next in chars.by_ref() {
                    sequence.push(next);
                    if next.is_ascii_alphabetic() {
                        break;
                    }
                }
                row.push_str(&sequence);
                if sequence == RESET {
                    style.clear();
                } else {
                    style.push_str(&sequence);
                }
                continue;
            }
            if ch.is_control() {
                continue;
            }
            let cells = cell_width(ch);
            if width > 0 && width.saturating_add(cells) > columns {
                if !style.is_empty() {
                    row.push_str(RESET);
                }
                rows.push(std::mem::replace(&mut row, style.clone()));
                width = 0;
            }
            row.push(ch);
            width = width.saturating_add(cells);
        }
        if !style.is_empty() {
            row.push_str(RESET);
        }
        rows.push(row);
    }
    rows
}

/// Approximate cell width: East Asian wide blocks and emoji take two cells and
/// combining marks none. Only file names can contain them, and a wrong guess
/// costs one early wrap.
const fn cell_width(ch: char) -> usize {
    match ch {
        '\u{0300}'..='\u{036f}' | '\u{200b}'..='\u{200f}' | '\u{fe00}'..='\u{fe0f}' => 0,
        '\u{1100}'..='\u{115f}'
        | '\u{2e80}'..='\u{a4cf}'
        | '\u{ac00}'..='\u{d7a3}'
        | '\u{f900}'..='\u{faff}'
        | '\u{fe30}'..='\u{fe6f}'
        | '\u{ff00}'..='\u{ff60}'
        | '\u{1f300}'..='\u{1faff}'
        | '\u{20000}'..='\u{3fffd}' => 2,
        _ => 1,
    }
}

#[cfg(test)]
#[path = "../../tests/unit/console/viewport.rs"]
mod tests;
