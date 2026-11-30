// Copyright (c) 2025 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

use super::{Attester, TeeEvidence};
use anyhow::{Context, Result};
use csv_rs::api::dcu::{AttestationReport, DcuDevice};
use serde::{Deserialize, Serialize};
use std::{cmp::min, fs, path::Path};
use tracing::warn;

const DCU_NODES_DIR: &str = "/sys/devices/virtual/kfd/kfd/topology/nodes";

#[derive(Serialize, Deserialize)]
struct DcuEvidence {
    attestation_reports: Vec<AttestationReport>,
}

#[derive(Debug, Clone, Copy)]
pub struct DcuDetector {
    tee: kbs_types::Tee,
}

impl DcuDetector {
    pub const fn new() -> Self {
        Self {
            tee: kbs_types::Tee::HygonDcu,
        }
    }
}

impl Default for DcuDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl crate::TeeDetector for DcuDetector {
    fn get_attester_name(&self) -> &'static str {
        "hygon-dcu-attester"
    }

    fn get_tee(&self) -> kbs_types::Tee {
        self.tee
    }

    fn detect_tee(&self) -> anyhow::Result<Option<crate::BoxedAttester>> {
        if !Path::new("/dev/mkfd").exists() {
            return Ok(None);
        }

        let std::result::Result::Ok(entries) = fs::read_dir(DCU_NODES_DIR) else {
            warn!("Cannot read DCU nodes directory: {DCU_NODES_DIR}");
            return Ok(None);
        };

        for entry in entries {
            let std::result::Result::Ok(entry) = entry else {
                warn!("Cannot read DCU node entry");
                continue;
            };

            let file_name = entry.file_name();
            let file_name_str = file_name.to_string_lossy();

            if file_name_str != "." && file_name_str != ".." {
                return Ok(Some(Box::new(DcuAttester::default())));
            }
        }

        Ok(None)
    }
}

#[derive(Debug, Default)]
pub struct DcuAttester {}

#[async_trait::async_trait]
impl Attester for DcuAttester {
    fn get_tee(&self) -> kbs_types::Tee {
        kbs_types::Tee::HygonDcu
    }

    async fn get_evidence(&self, mut report_data: Vec<u8>) -> Result<TeeEvidence> {
        let mut mnonce = [0u8; 64];
        if report_data.len() > 64 {
            warn!("DCU Attester: maximum report data size is 64 bytes, truncating input");
        }
        report_data.resize(64, 0);
        mnonce.copy_from_slice(&report_data[0..min(64, report_data.len())]);

        let mut dcu_device = DcuDevice::new()?;
        let attestation_reports = dcu_device.get_report(mnonce)?;
        let evidence = DcuEvidence {
            attestation_reports,
        };

        serde_json::to_value(&evidence).context("Serialize Hygon DCU evidence failed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[ignore]
    #[tokio::test]
    async fn test_csv_get_evidence() {
        let attester = DcuAttester::default();
        let report_data: Vec<u8> = vec![0; 16];

        let evidence = attester.get_evidence(report_data).await;
        assert!(evidence.is_ok());
    }
}
