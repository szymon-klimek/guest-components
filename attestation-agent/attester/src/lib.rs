// Copyright (c) 2022 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

use anyhow::*;
use kbs_types::{HashAlgorithm, Tee};

mod tee_detector;
pub use tee_detector::TeeDetector;

mod attesters;
pub use attesters::Attesters;

pub mod sample;
pub mod sample_device;
#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;
pub mod utils;

#[cfg(feature = "az-snp-vtpm-attester")]
pub mod az_snp_vtpm;

#[cfg(feature = "az-tdx-vtpm-attester")]
pub mod az_tdx_vtpm;

#[cfg(feature = "cca-attester")]
pub mod cca;

#[cfg(feature = "tdx-attester")]
pub mod tdx;

#[cfg(feature = "sgx-attester")]
pub mod sgx_dcap;

#[cfg(feature = "snp-attester")]
pub mod snp;

#[cfg(feature = "csv-attester")]
pub mod csv;

#[cfg(feature = "hygon-dcu-attester")]
pub mod hygon_dcu;

#[cfg(feature = "tsm-report")]
pub mod tsm_report;

#[cfg(feature = "se-attester")]
pub mod se;

#[cfg(feature = "tpm-attester")]
pub mod tpm;

#[cfg(feature = "nvidia-attester")]
pub mod nvidia;

#[cfg(feature = "nvidia-dpu-attester")]
pub mod nvidia_dpu;

pub type BoxedAttester = Box<dyn Attester + Send + Sync>;

/// A shared attester instance; cloning the handle does not repeat detection.
pub type SharedAttester = std::sync::Arc<dyn Attester + Send + Sync>;

#[derive(Debug, PartialEq, Eq)]
pub enum InitDataResult {
    Ok,
    Unsupported,
    /// The platform supports initdata binding, but the register meant to carry
    /// the digest was left unset, so the digest is not bound yet.
    NotBound,
}

pub type TeeEvidence = serde_json::Value;

#[async_trait::async_trait]
pub trait Attester {
    /// Returns this attester's platform identity without probing hardware.
    fn get_tee(&self) -> Tee;

    /// Call the hardware driver to get the Hardware specific evidence.
    /// The parameter `report_data` will be used as the user input of the
    /// evidence to avoid reply attack.
    async fn get_evidence(&self, report_data: Vec<u8>) -> Result<TeeEvidence>;

    /// Whether the Attester supports extending runtime measurement.
    fn supports_runtime_measurement(&self) -> bool {
        false
    }

    /// Extend TEE specific dynamic measurement register
    /// to enable dynamic measurement capabilities for input data at runtime.
    /// The input event_digest would be truncated or padded to the size of
    /// the register.
    async fn extend_runtime_measurement(
        &self,
        _event_digest: Vec<u8>,
        _register_index: u64,
    ) -> Result<()> {
        bail!("The Attester does not support extending runtime measurement")
    }

    async fn bind_init_data(&self, _init_data_digest: &[u8]) -> Result<InitDataResult> {
        Ok(InitDataResult::Unsupported)
    }

    /// This function is used to get the runtime measurement registry value of
    /// the given PCR register index. Different platforms have different mapping
    /// relationship between PCR and platform RTMR.
    async fn get_runtime_measurement(&self, _pcr_index: u64) -> Result<Vec<u8>> {
        bail!("The Attester does not support getting runtime measurement")
    }

    /// This function is used to get the CC measurement register value of
    /// the given PCR register index. Different platforms have different mapping
    /// relationship between PCR and platform RTMR.
    ///
    /// Reference https://uefi.org/specs/UEFI/2.11/38_Confidential_Computing.html#vendor-specific-information
    fn pcr_to_ccmr(&self, _pcr_index: u64) -> u64 {
        panic!("Unimplemented")
    }

    /// Returns the hash algorithm used by the Confidential Computing Event Log (CCEL).
    /// The algorithm is defined by the platform.  
    ///
    /// If the platform does not support runtime measurement or the algorithm cannot
    /// be determined, this function will panic.
    fn ccel_hash_algorithm(&self) -> HashAlgorithm {
        panic!("Unimplemented")
    }
}
