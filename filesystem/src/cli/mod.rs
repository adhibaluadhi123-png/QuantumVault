use std::path::Path;

pub enum VaultCommand {
    Init {
        vault_path: String,
    },
    Mount {
        vault_path: String,
        mount_point: String,
    },
}

pub fn parse_arguments() -> Result<VaultCommand, String> {
    let args: Vec<String> = std::env::args().collect();

    match args.get(1).map(String::as_str) {
        Some("init") if args.len() == 3 => {
            Ok(VaultCommand::Init {
                vault_path: args[2].clone(),
            })
        }

        Some("mount") if args.len() == 4 => {
            Ok(VaultCommand::Mount {
                vault_path: args[2].clone(),
                mount_point: args[3].clone(),
            })
        }

        _ => Err(
            "Usage:\n\
             quantumvault init <vault_path>\n\
             quantumvault mount <vault_path> <mount_point>"
                .to_string()
        ),
    }
}

pub fn validate_vault_path(path: &str) -> Result<(), String> {
    let vault_path = Path::new(path);

    if !vault_path.exists() {
        return Err("Vault path does not exist".to_string());
    }

    if !vault_path.is_dir() {
        return Err("Vault path must be a directory".to_string());
    }

    if !vault_path.join("metadata.bin").is_file() {
        return Err("Vault metadata is missing".to_string());
    }

    Ok(())
}

pub fn prompt_master_password() -> Result<String, String> {
    rpassword::prompt_password(
        "Enter QuantumVault master password: "
    )
    .map_err(|e| format!("Password input failed: {e}"))
}
