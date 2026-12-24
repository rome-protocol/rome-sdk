//! Parser for `DoTxBatch` execution traces — extracts per-sub-call + per-CPI
//! breakdown from Solana `meta.log_messages`. Surfaced via the
//! `debug_traceRomeTransaction` JSON-RPC endpoint.
//!
//! The Rome program emits structured logs during DoTxBatch execution:
//!   - `Program log: Instruction: Atomic batch transaction` — start marker
//!   - `Program log: Lock` — locking phase
//!   - `Program log: Run batch` — main loop entered
//!   - `Program log: Call N of M` — start of sub-call N (1-indexed)
//!   - EVM frame logs from `push_call_snapshot`: `Call: from X, to Y`
//!   - Solana CPI invocation lines: `Program <pubkey> invoke [depth]`
//!     and matching `Program <pubkey> success` / `failed`
//!   - `Program log: Commit` — successful completion
//!   - `Program log: Exit`
//!
//! The parser walks the log slice once, segments by `Call N of M`, and
//! associates each Solana CPI block with the enclosing sub-call.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BatchTrace {
    pub sub_calls: Vec<SubCallTrace>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SubCallTrace {
    /// 0-indexed sub-call position within the batch.
    pub index: usize,
    /// Solana CPIs dispatched by this sub-call's EVM execution. Includes
    /// nested CPIs at depth > 2 (the Solana runtime emits one line per
    /// invoke level).
    pub cpis: Vec<CpiTrace>,
    /// Raw `Program log: ...` lines emitted between this sub-call's start
    /// boundary and the next sub-call (or `Commit`). Excludes lines
    /// already extracted as CPI invocations.
    pub evm_lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CpiTrace {
    /// Solana program ID invoked.
    pub program_id: String,
    /// Invoke depth (Solana CPI depth — outermost Rome tx is depth 1, so
    /// CPIs dispatched by Rome's program start at depth 2).
    pub depth: u32,
    /// `true` if `Program <id> success`; `false` if `Program <id> failed`.
    pub success: bool,
    /// `Program log:` lines emitted while this CPI frame was active.
    pub logs: Vec<String>,
}

/// Parse a batch tx's Solana log_messages into a structured trace. Returns
/// `None` if the logs don't contain a DoTxBatch start marker (e.g., they
/// belong to a different Rome instruction or to an unrelated tx).
pub fn parse_batch_trace(log_messages: &[String]) -> Option<BatchTrace> {
    // Find the DoTxBatch start marker. If absent, this isn't a batch tx.
    let start = log_messages
        .iter()
        .position(|l| l.contains("Instruction: Atomic batch transaction"))?;

    let mut sub_calls: Vec<SubCallTrace> = Vec::new();
    let mut current: Option<SubCallTrace> = None;
    let mut cpi_stack: Vec<(String, u32, Vec<String>)> = Vec::new();

    for line in &log_messages[start + 1..] {
        // Sub-call boundary: `Program log: Call N of M`
        if let Some(call_n) = parse_call_boundary(line) {
            // Close out the previous sub-call (if any).
            if let Some(sc) = current.take() {
                sub_calls.push(sc);
            }
            current = Some(SubCallTrace {
                index: call_n.saturating_sub(1),
                cpis: Vec::new(),
                evm_lines: Vec::new(),
            });
            continue;
        }

        // End-of-batch markers.
        if line.contains("Program log: Commit") || line.contains("Program log: Exit") {
            if let Some(sc) = current.take() {
                sub_calls.push(sc);
            }
            break;
        }

        // CPI invoke: `Program <pubkey> invoke [depth]`
        if let Some((program_id, depth)) = parse_cpi_invoke(line) {
            cpi_stack.push((program_id, depth, Vec::new()));
            continue;
        }

        // CPI exit: `Program <pubkey> success` or `failed`
        if let Some((program_id, success)) = parse_cpi_exit(line) {
            if let Some((stack_id, depth, logs)) = cpi_stack.pop() {
                debug_assert_eq!(stack_id, program_id, "CPI stack mismatch");
                if let Some(sc) = current.as_mut() {
                    sc.cpis.push(CpiTrace {
                        program_id: stack_id,
                        depth,
                        success,
                        logs,
                    });
                }
            }
            continue;
        }

        // Program log lines: route into the topmost active CPI if any, else
        // attach to the current sub-call's EVM lines.
        if let Some(content) = line.strip_prefix("Program log: ") {
            if let Some((_, _, logs)) = cpi_stack.last_mut() {
                logs.push(content.to_string());
            } else if let Some(sc) = current.as_mut() {
                sc.evm_lines.push(content.to_string());
            }
        }
    }

    Some(BatchTrace { sub_calls })
}

/// Parse `Program log: Call N of M` → `Some(N)`.
fn parse_call_boundary(line: &str) -> Option<usize> {
    let suffix = line.strip_prefix("Program log: Call ")?;
    let n_str = suffix.split_whitespace().next()?;
    n_str.parse().ok()
}

/// Parse `Program <pubkey> invoke [depth]` → `Some((pubkey, depth))`.
pub(crate) fn parse_cpi_invoke(line: &str) -> Option<(String, u32)> {
    parse_cpi_invoke_ref(line).map(|(id, depth)| (id.to_string(), depth))
}

/// `parse_cpi_invoke` without allocating: the program id borrows from `line`.
pub(crate) fn parse_cpi_invoke_ref(line: &str) -> Option<(&str, u32)> {
    let after_program = line.strip_prefix("Program ")?;
    let (program_id, rest) = after_program.split_once(' ')?;
    let depth_part = rest.strip_prefix("invoke [")?;
    let depth_str = depth_part.strip_suffix(']')?;
    let depth = depth_str.parse().ok()?;
    Some((program_id, depth))
}

/// The program id of a `Program <pubkey> success` or `failed...` line, borrowed from `line`.
pub(crate) fn parse_cpi_exit_ref(line: &str) -> Option<&str> {
    let after_program = line.strip_prefix("Program ")?;
    let (program_id, rest) = after_program.split_once(' ')?;
    (rest == "success" || rest.starts_with("failed")).then_some(program_id)
}

/// Parse `Program <pubkey> success` or `failed: ...` → `Some((pubkey, success))`.
fn parse_cpi_exit(line: &str) -> Option<(String, bool)> {
    let after_program = line.strip_prefix("Program ")?;
    let (program_id, rest) = after_program.split_once(' ')?;
    if rest == "success" {
        Some((program_id.to_string(), true))
    } else if rest.starts_with("failed") {
        Some((program_id.to_string(), false))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(s: &str) -> Vec<String> {
        s.trim().lines().map(|l| l.to_string()).collect()
    }

    #[test]
    fn parses_two_sub_call_batch_with_one_cpi() {
        let log = lines(r#"
Program RomeEvmProgramId... invoke [1]
Program log: Instruction: Atomic batch transaction
Program log: Lock
Program log: Run batch
Program log: Call 1 of 2
Program log: Call: from aabb..., to ccdd...
Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA invoke [2]
Program log: SPL: TransferChecked
Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA success
Program log: Call 2 of 2
Program log: Call: from aabb..., to eeff...
Program log: Commit
Program log: Exit
Program RomeEvmProgramId... success
        "#);

        let trace = parse_batch_trace(&log).expect("should detect batch");

        assert_eq!(trace.sub_calls.len(), 2);

        // Sub-call 0: 1 CPI to SPL Token
        assert_eq!(trace.sub_calls[0].index, 0);
        assert_eq!(trace.sub_calls[0].cpis.len(), 1);
        assert_eq!(
            trace.sub_calls[0].cpis[0].program_id,
            "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
        );
        assert_eq!(trace.sub_calls[0].cpis[0].depth, 2);
        assert!(trace.sub_calls[0].cpis[0].success);
        assert_eq!(
            trace.sub_calls[0].cpis[0].logs,
            vec!["SPL: TransferChecked".to_string()]
        );
        assert_eq!(
            trace.sub_calls[0].evm_lines,
            vec!["Call: from aabb..., to ccdd...".to_string()]
        );

        // Sub-call 1: no CPI
        assert_eq!(trace.sub_calls[1].index, 1);
        assert_eq!(trace.sub_calls[1].cpis.len(), 0);
        assert_eq!(
            trace.sub_calls[1].evm_lines,
            vec!["Call: from aabb..., to eeff...".to_string()]
        );
    }

    #[test]
    fn returns_none_for_non_batch_tx() {
        let log = lines(r#"
Program RomeEvmProgramId... invoke [1]
Program log: Instruction: Atomic transaction
Program log: Lock
Program log: Init
Program log: Execute
Program log: Commit
Program log: Exit
Program RomeEvmProgramId... success
        "#);

        assert!(parse_batch_trace(&log).is_none(),
            "non-batch tx must not produce a BatchTrace");
    }

    #[test]
    fn captures_failed_cpi() {
        let log = lines(r#"
Program RomeEvmProgramId... invoke [1]
Program log: Instruction: Atomic batch transaction
Program log: Lock
Program log: Run batch
Program log: Call 1 of 1
Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA invoke [2]
Program log: SPL: TransferChecked
Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA failed: insufficient funds
Program log: Commit
Program log: Exit
Program RomeEvmProgramId... success
        "#);

        let trace = parse_batch_trace(&log).expect("should detect batch");
        assert_eq!(trace.sub_calls.len(), 1);
        assert_eq!(trace.sub_calls[0].cpis.len(), 1);
        assert!(!trace.sub_calls[0].cpis[0].success);
    }

    #[test]
    fn handles_nested_cpis() {
        // CPI A invokes CPI B (depth 3). Stack-based parsing must keep them
        // straight and emit them as separate CpiTrace entries on the sub-call.
        let log = lines(r#"
Program RomeEvmProgramId... invoke [1]
Program log: Instruction: Atomic batch transaction
Program log: Lock
Program log: Run batch
Program log: Call 1 of 1
Program ProgramA... invoke [2]
Program log: A entered
Program ProgramB... invoke [3]
Program log: B entered
Program ProgramB... success
Program log: A continuing
Program ProgramA... success
Program log: Commit
Program log: Exit
Program RomeEvmProgramId... success
        "#);

        let trace = parse_batch_trace(&log).expect("should detect batch");
        assert_eq!(trace.sub_calls.len(), 1);
        assert_eq!(trace.sub_calls[0].cpis.len(), 2,
            "both nested CPIs should appear (popped onto cpis vec)");
        // B finished first (popped from inner stack), then A
        assert_eq!(trace.sub_calls[0].cpis[0].program_id, "ProgramB...");
        assert_eq!(trace.sub_calls[0].cpis[0].depth, 3);
        assert_eq!(trace.sub_calls[0].cpis[1].program_id, "ProgramA...");
        assert_eq!(trace.sub_calls[0].cpis[1].depth, 2);
    }
}
