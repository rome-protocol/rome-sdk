//! Tip-instruction builder.
//!
//! Jito bundles convention: the tip is paid by appending a System-program
//! transfer instruction (or a dedicated tip transaction) inside the bundle.
//! `build_tip_ix` is the smallest possible primitive — it takes a payer pubkey,
//! a Jito tip-account pubkey (one of the 8 cached entries from
//! `getTipAccounts`), and a lamport amount, and returns a System-program
//! `transfer` `Instruction`.
//!
//! The instruction is intentionally bare: the caller (`BundleBuilder`) decides
//! whether to fold it into the inner transaction or sign it as its own
//! transaction within the bundle. v1 takes the latter route — the tip ix
//! becomes a dedicated 1-ix transaction at the tail of the bundle, signed by
//! the bundle payer.

use {
    solana_sdk::{instruction::Instruction, pubkey::Pubkey},
    solana_system_interface::instruction as system_ix,
};

/// Build a System-program transfer instruction that pays `lamports` from
/// `payer` to `tip_account`. The returned `Instruction` is unsigned and has
/// no compute-budget wrapping — the caller is expected to compose it into a
/// transaction (often the bundle's tip transaction).
pub fn build_tip_ix(payer: &Pubkey, tip_account: &Pubkey, lamports: u64) -> Instruction {
    system_ix::transfer(payer, tip_account, lamports)
}

#[cfg(test)]
mod tests {
    use super::*;
    use solana_sdk::signer::{keypair::Keypair, Signer};

    #[test]
    fn build_tip_ix_yields_system_transfer() {
        let payer = Keypair::new().pubkey();
        let tip = Keypair::new().pubkey();
        let ix = build_tip_ix(&payer, &tip, 50_000);
        // The ix targets the System program at the canonical all-1s pubkey.
        assert_eq!(ix.program_id, solana_system_interface::program::ID);
        // Two account references: payer (signer, writable) and tip (writable).
        assert_eq!(ix.accounts.len(), 2);
        assert_eq!(ix.accounts[0].pubkey, payer);
        assert!(ix.accounts[0].is_signer);
        assert!(ix.accounts[0].is_writable);
        assert_eq!(ix.accounts[1].pubkey, tip);
        assert!(!ix.accounts[1].is_signer);
        assert!(ix.accounts[1].is_writable);
    }

    #[test]
    fn build_tip_ix_encodes_lamports_in_data() {
        let payer = Keypair::new().pubkey();
        let tip = Keypair::new().pubkey();
        let ix = build_tip_ix(&payer, &tip, 12_345);
        // System transfer encoding: 4-byte LE discriminator (2 = Transfer) +
        // 8-byte LE lamports. Total 12 bytes. Verify the lamports field.
        assert_eq!(ix.data.len(), 12);
        let lamports_bytes = &ix.data[4..12];
        let lamports = u64::from_le_bytes(lamports_bytes.try_into().unwrap());
        assert_eq!(lamports, 12_345);
    }
}
