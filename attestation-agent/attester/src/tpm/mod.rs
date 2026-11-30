// Copyright (c) 2025 Confidential Containers Project Authors
//
// SPDX-License-Identifier: Apache-2.0
//

use super::{Attester, InitDataResult, TeeEvidence};
use crate::utils::truncate_digest;
pub mod utils;

use self::utils::{
    TpmQuote, detect_tpm_device, extend_pcr, get_ak_handle, get_quote, read_ak_public_key,
    read_all_pcrs,
};
use anyhow::{Result, anyhow};
use base64::Engine;
use serde::{Deserialize, Serialize};
use tracing::info;

const PCR_SLOT_8: u64 = 8;
const TPM_REPORT_DATA_SIZE: usize = 32;
const TPM_HASH_ALGORITHM: &str = "SHA256";

/// Evidence structure for the TPM Attester.
#[derive(Serialize, Deserialize, Debug)]
pub struct Evidence {
    pub tpm_quote: TpmQuote,
    pub ak_public: String,
}

#[derive(Debug, Clone, Copy)]
pub struct TpmDetector {
    tee: kbs_types::Tee,
}

impl TpmDetector {
    pub const fn new() -> Self {
        Self {
            tee: kbs_types::Tee::Tpm,
        }
    }
}

impl Default for TpmDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl crate::TeeDetector for TpmDetector {
    fn get_attester_name(&self) -> &'static str {
        "tpm-attester"
    }

    fn get_tee(&self) -> kbs_types::Tee {
        self.tee
    }

    fn detect_tee(&self) -> Result<Option<crate::BoxedAttester>> {
        // Match the original detection policy: an unusable TPM is not selected.
        match TpmAttester::new() {
            Ok(attester) => Ok(Some(Box::new(attester))),
            Err(_) => Ok(None),
        }
    }
}

/// TpmAttester struct holds the path to the detected TPM device.
#[derive(Debug, Default)]
pub struct TpmAttester {
    tpm_device: String,
    ak_handle_raw: u32,
}

impl TpmAttester {
    /// Creates a new TpmAttester.
    ///
    /// This function will detect the appropriate TPM device on the system once.
    /// And also retrieve the AK handle.
    /// It returns an error if no suitable TPM device or AK handle is found.
    pub fn new() -> Result<Self> {
        let tpm_device = detect_tpm_device().ok_or_else(|| anyhow!("No TPM device found"))?;
        let ak_handle_raw = get_ak_handle().ok_or_else(|| anyhow!("Failed to get AK handle"))?;
        info!(
            "[TPM Attester] Initialized using TPM device: {} and AK handle: {}",
            &tpm_device, &ak_handle_raw,
        );
        Ok(Self {
            tpm_device,
            ak_handle_raw,
        })
    }
}

#[async_trait::async_trait]
impl Attester for TpmAttester {
    fn get_tee(&self) -> kbs_types::Tee {
        kbs_types::Tee::Tpm
    }

    /// Get evidence for the TPM attester.
    async fn get_evidence(&self, mut report_data: Vec<u8>) -> Result<TeeEvidence> {
        // Ensure report_data is exactly 64 bytes,
        // truncating if longer or padding with zeros if shorter
        report_data.resize(TPM_REPORT_DATA_SIZE, 0);
        let ak_public_bytes = read_ak_public_key(&self.tpm_device, self.ak_handle_raw)?;
        let tpm_quote = get_quote(
            &self.tpm_device,
            self.ak_handle_raw,
            &report_data,
            TPM_HASH_ALGORITHM,
        )?;

        let evidence = Evidence {
            tpm_quote,
            ak_public: base64::engine::general_purpose::STANDARD.encode(ak_public_bytes),
        };
        Ok(serde_json::to_value(&evidence)?)
    }

    fn supports_runtime_measurement(&self) -> bool {
        true
    }

    /// Extend runtime measurement for the TPM attester.
    async fn extend_runtime_measurement(
        &self,
        event_digest: Vec<u8>,
        register_index: u64,
    ) -> Result<()> {
        // Use the stored tpm_device path.
        extend_pcr(&self.tpm_device, event_digest, register_index)
            .map_err(|e| anyhow!("Failed to extend PCR: {e}"))?;
        Ok(())
    }

    /// Bind init data for the TPM attester (extends PCR 8).
    async fn bind_init_data(&self, init_data_digest: &[u8]) -> Result<InitDataResult> {
        let digest = truncate_digest::<32>(init_data_digest)?;
        // Use the stored tpm_device path.
        extend_pcr(&self.tpm_device, digest.to_vec(), PCR_SLOT_8)
            .map_err(|e| anyhow!("Failed to extend PCR for init data: {e}"))?;
        Ok(InitDataResult::Ok)
    }

    /// Get runtime measurement (PCR value) for the given index.
    async fn get_runtime_measurement(&self, index: u64) -> Result<Vec<u8>> {
        // Use the stored tpm_device path.
        let pcrs = read_all_pcrs(&self.tpm_device, TPM_HASH_ALGORITHM)?;
        let idx = index as usize;
        let target_pcr = pcrs
            .get(idx)
            .ok_or_else(|| anyhow!("Register index out of bounds"))?;
        let pcr_value = hex::decode(target_pcr)?;
        Ok(pcr_value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TeeDetector;

    #[test]
    fn constructor_failure_is_treated_as_absent() {
        const CHILD: &str = "ATTESTER_TEST_TPM_CONSTRUCTOR_FAILURE";
        if std::env::var_os(CHILD).is_some() {
            assert!(TpmAttester::new().is_err());
            assert!(TpmDetector::new().detect_tee().unwrap().is_none());
            return;
        }

        // Isolate environment overrides from parallel tests. No TPM is accessed:
        // /dev/null satisfies the path check, then AK parsing fails in new().
        let executable = std::env::current_exe().unwrap();
        let missing_device = executable.join("missing-tpm-device");
        for device in [missing_device.as_path(), std::path::Path::new("/dev/null")] {
            let output = std::process::Command::new(&executable)
                .args([
                    "--exact",
                    "tpm::tests::constructor_failure_is_treated_as_absent",
                ])
                .env(CHILD, "1")
                .env("AA_TPM_DEVICE", device)
                .env("AA_TPM_AK_HANDLE", "invalid")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "TPM detection regression for {}:\n{}\n{}",
                device.display(),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}
