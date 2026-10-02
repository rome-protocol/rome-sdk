use {
    crate::{
        error::{ProgramResult, RomeEvmError::Custom},
        RomeEVMClient, CARGO_PKG_VERSION,
    },
    goblin::{
        container::{Container, Ctx},
        elf::{section_header::SHT_DYNSYM, Elf, Symtab},
    },
    rome_solana::solana_rpc_client::SolanaRpcClient,
    scroll::Endian,
    serde::{Deserialize, Serialize},
    solana_commitment_config::CommitmentConfig,
    solana_loader_v3_interface::state::UpgradeableLoaderState::{self, *},
    solana_sdk::{account::Account, account_utils::StateMut, pubkey::Pubkey},
    solana_sdk_ids::{bpf_loader, bpf_loader_upgradeable},
    std::sync::Arc,
};

struct Version {
    major: String,
    minor: String,
    #[allow(dead_code)]
    patch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildInfo {
    pub version: String,
    pub compile_datetime: String,
    pub rustc_version: String,
    pub cargo_cfg_feature: String,
    pub git_hash: String,
}

impl RomeEVMClient {
    pub async fn program_build_info(
        program_id: &Pubkey,
        cli: Arc<dyn SolanaRpcClient>,
    ) -> ProgramResult<BuildInfo> {
        let program = get_program(program_id, cli)
            .await
            .map_err(|e| Custom(e.to_string()))?;

        // Prefer the magic-delimited blob (works on symbol-stripped SBPFv3
        // programs); fall back to the per-symbol path for older v0 programs
        // that predate the blob but still carry a symbol table.
        if let Some(info) = parse_build_info_blob(&program) {
            return Ok(info);
        }

        let version = elf(&program, "CARGO_PKG_VERSION").await?;
        let git_hash = elf(&program, "GIT_HASH").await?;
        let rustc_version = elf(&program, "RUSTC_VERSION").await?;
        let compile_datetime = elf(&program, "COMPILE_DATETIME").await?;
        let cargo_cfg_feature = elf(&program, "CARGO_CFG_FEATURE").await?;

        let info = BuildInfo {
            version,
            git_hash,
            rustc_version,
            compile_datetime,
            cargo_cfg_feature,
        };
        Ok(info)
    }
    pub async fn is_compatible(
        program_id: &Pubkey,
        cli: Arc<dyn SolanaRpcClient>,
    ) -> ProgramResult<bool> {
        let f = |v: &str| -> ProgramResult<Version> {
            let vec = v.split('.').map(|a| a.to_string()).collect::<Vec<_>>();
            if vec.len() != 3 {
                return Err(Custom(format!("error to parse version: {}", v)));
            }

            Ok(Version {
                major: vec[0].clone(),
                minor: vec[1].clone(),
                patch: vec[2].clone(),
            })
        };

        let program = get_program(program_id, cli)
            .await
            .map_err(|e| Custom(e.to_string()))?;

        let prg_v_str = match parse_build_info_blob(&program) {
            Some(info) => info.version,
            None => elf(&program, "CARGO_PKG_VERSION").await?,
        };
        let cli_v_str = CARGO_PKG_VERSION.to_string();

        let prg_v = f(&prg_v_str)?;
        let cli_v = f(&cli_v_str)?;

        let mut ok = true;

        // Under `emulator-inproc` the `emulator` crate is a real dependency
        // (built from the same `rome-evm` checkout as the program),
        // so its version is a meaningful drift signal. Under `emulator-rpc`
        // there's no local `emulator` crate to compare against — the
        // standalone RPC service tracks its own version independently — so
        // this half of the check is skipped rather than compared against a
        // meaningless stand-in.
        #[cfg(feature = "emulator-inproc")]
        {
            let emu_v_str = emulator::CARGO_PKG_VERSION.to_string();
            let emu_v = f(&emu_v_str)?;
            if prg_v.major != emu_v.major || prg_v.minor != emu_v.minor {
                println!(
                    "Incompatible versions of rome-evm program and emulator: program {}, emulator {}",
                    prg_v_str, emu_v_str
                );
                ok = false;
            }
        }

        if prg_v.major != cli_v.major || prg_v.minor != cli_v.minor {
            println!("Incompatible versions of rome-evm program and rome-evm-client: program {}, rome-evm-client {}",
                prg_v_str, cli_v_str
            );
            ok = false;
        }

        Ok(ok)
    }
}

/// Magic markers bracketing the self-describing build-info blob embedded in
/// `.rodata` by the `elf!` macro in rome-evm. The blob survives the
/// symbol-table stripping that SBPFv3 ELFs undergo, so it is the only reliable
/// way to read build metadata off a v3 program (the per-symbol path below only
/// works on v0 programs that still carry a symbol table).
const BUILD_INFO_START: &[u8] = b"<<ROME_BUILD_INFO>>\n";
const BUILD_INFO_END: &[u8] = b"\n<<END_ROME_BUILD_INFO>>";

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Parse the magic-delimited build-info blob from raw program bytes.
/// Returns `None` if the blob is absent (e.g. a program built before the
/// blob was added), letting callers fall back to the symbol-table path.
fn parse_build_info_blob(program: &[u8]) -> Option<BuildInfo> {
    let start = find_subslice(program, BUILD_INFO_START)?;
    let body_start = start + BUILD_INFO_START.len();
    let end_rel = find_subslice(&program[body_start..], BUILD_INFO_END)?;
    let body = &program[body_start..body_start + end_rel];

    let fields: Vec<&str> = std::str::from_utf8(body).ok()?.split('\n').collect();
    if fields.len() != 5 {
        return None;
    }
    Some(BuildInfo {
        version: fields[0].to_string(),
        git_hash: fields[1].to_string(),
        rustc_version: fields[2].to_string(),
        compile_datetime: fields[3].to_string(),
        cargo_cfg_feature: fields[4].to_string(),
    })
}

async fn elf(program: &Vec<u8>, name: &str) -> ProgramResult<String> {
    let elf = Elf::parse(&program).map_err(|e| Custom(e.to_string()))?;

    let container = if elf.is_64 {
        Container::Big
    } else {
        Container::Little
    };

    let endian = if elf.little_endian {
        Endian::Little
    } else {
        Endian::Big
    };

    let header = elf
        .section_headers
        .into_iter()
        .find(|h| h.sh_type == SHT_DYNSYM)
        .ok_or(Custom("elf header not found".to_string()))?;

    let tab = Symtab::parse(
        &program,
        header.sh_offset as usize,
        (header.sh_size / header.sh_entsize) as usize,
        Ctx::new(container, endian),
    )
    .map_err(|e| Custom(e.to_string()))?;

    let item = tab
        .iter()
        .find(|a| &elf.dynstrtab[a.st_name] == name)
        .ok_or(Custom(format!("elf parse error: {} not found", name)))?;

    let left = item.st_value as usize;
    let right = (item.st_value + item.st_size) as usize;
    let slice = &program
        .get(left..right)
        .ok_or(Custom("elf parse error: out of bounds".to_string()))?;

    let val = String::from(std::str::from_utf8(slice).map_err(|e| Custom(e.to_string()))?);

    Ok(val)
}

async fn get_program(
    program_id: &Pubkey,
    cli: Arc<dyn SolanaRpcClient>,
) -> anyhow::Result<Vec<u8>> {
    let drain = |a: Account, offset: usize| -> anyhow::Result<Vec<u8>> {
        let Account { mut data, .. } = a;
        Ok(data.drain(offset..).collect())
    };
    let program_data = |a: Account| -> anyhow::Result<Vec<u8>> {
        match a.state() {
            Ok(ProgramData { .. }) => {
                drain(a, UpgradeableLoaderState::size_of_programdata_metadata())
            }
            Err(e) => Err(anyhow::anyhow!(
                "error to deserialize program account: {}",
                e.to_string()
            )),
            _ => Err(anyhow::anyhow!("unexpected program account state")),
        }
    };

    let acc = get_account(cli.clone(), program_id).await?;

    match acc.owner {
        bpf_loader::ID => Ok(acc.data),
        bpf_loader_upgradeable::ID => match acc.state() {
            Ok(Program {
                programdata_address: key,
            }) => {
                let program = get_account(cli, &key).await?;
                program_data(program)
            }
            Ok(Buffer { .. }) => drain(acc, UpgradeableLoaderState::size_of_buffer_metadata()),
            Err(e) => Err(anyhow::anyhow!(
                "error to deserialize bpf_loader_upgradeable account: {}",
                e.to_string()
            )),
            _ => Err(anyhow::anyhow!("unexpected UpgradeableLoaderState")),
        },
        _ => Err(anyhow::anyhow!("unknown or deprecated bpf_loader")),
    }
}

async fn get_account(cli: Arc<dyn SolanaRpcClient>, key: &Pubkey) -> anyhow::Result<Account> {
    cli.get_account_with_commitment(key, CommitmentConfig::confirmed())
        .await?
        .value
        .ok_or(anyhow::anyhow!("account not found {}", key))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_blob(fields: [&str; 5]) -> Vec<u8> {
        let mut v = Vec::new();
        // surround with junk to mimic .rodata neighbours
        v.extend_from_slice(b"....preceding rodata....");
        v.extend_from_slice(BUILD_INFO_START);
        v.extend_from_slice(fields.join("\n").as_bytes());
        v.extend_from_slice(BUILD_INFO_END);
        v.extend_from_slice(b"....trailing rodata....");
        v
    }

    #[test]
    fn parses_blob_from_surrounding_bytes() {
        let blob = make_blob([
            "1.2.3",
            "c187824c001b49d66989d014d8cd459d2f15ac99",
            "1.89.0-dev",
            "2026-06-18T22:26:11Z",
            "custom-heap,testnet",
        ]);
        let info = parse_build_info_blob(&blob).expect("blob should parse");
        assert_eq!(info.version, "1.2.3");
        assert_eq!(info.git_hash, "c187824c001b49d66989d014d8cd459d2f15ac99");
        assert_eq!(info.rustc_version, "1.89.0-dev");
        assert_eq!(info.compile_datetime, "2026-06-18T22:26:11Z");
        assert_eq!(info.cargo_cfg_feature, "custom-heap,testnet");
    }

    #[test]
    fn returns_none_when_blob_absent() {
        assert!(parse_build_info_blob(b"no markers here at all").is_none());
    }

    #[test]
    fn returns_none_on_wrong_field_count() {
        let mut v = Vec::new();
        v.extend_from_slice(BUILD_INFO_START);
        v.extend_from_slice(b"only\ntwo");
        v.extend_from_slice(BUILD_INFO_END);
        assert!(parse_build_info_blob(&v).is_none());
    }
}
