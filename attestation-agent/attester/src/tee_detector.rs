// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

use crate::BoxedAttester;
use anyhow::Result;
use kbs_types::Tee;

/// A lightweight detector, separate from an attester's runtime resources.
/// `Sync` permits immutable static lists of detector references.
pub trait TeeDetector: Sync {
    /// Returns the detector's name without allocating or probing hardware.
    fn get_attester_name(&self) -> &'static str;

    /// Returns the detector's platform identity without probing hardware.
    fn get_tee(&self) -> Tee;

    /// Returns `None` when the platform is absent, or its attester when detected.
    /// Attester construction failures are errors, not an absent platform.
    fn detect_tee(&self) -> Result<Option<BoxedAttester>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    // Both const and static lists work without heap allocation or hardware probes.
    const DETECTORS: &[(&dyn TeeDetector, &str)] = &[
        (&crate::sample::SampleDetector::new(), "sample-attester"),
        (
            &crate::sample_device::SampleDeviceDetector::new(),
            "sample-device-attester",
        ),
        #[cfg(feature = "tdx-attester")]
        (&crate::tdx::TdxDetector::new(), "tdx-attester"),
        #[cfg(feature = "sgx-attester")]
        (&crate::sgx_dcap::SgxDcapDetector::new(), "sgx-attester"),
        #[cfg(feature = "az-snp-vtpm-attester")]
        (
            &crate::az_snp_vtpm::AzSnpVtpmDetector::new(),
            "az-snp-vtpm-attester",
        ),
        #[cfg(feature = "az-tdx-vtpm-attester")]
        (
            &crate::az_tdx_vtpm::AzTdxVtpmDetector::new(),
            "az-tdx-vtpm-attester",
        ),
        #[cfg(feature = "snp-attester")]
        (&crate::snp::SnpDetector::new(), "snp-attester"),
        #[cfg(feature = "csv-attester")]
        (&crate::csv::CsvDetector::new(), "csv-attester"),
        #[cfg(feature = "cca-attester")]
        (&crate::cca::CcaDetector::new(), "cca-attester"),
        #[cfg(feature = "se-attester")]
        (&crate::se::SeDetector::new(), "se-attester"),
        #[cfg(feature = "tpm-attester")]
        (&crate::tpm::TpmDetector::new(), "tpm-attester"),
        #[cfg(feature = "hygon-dcu-attester")]
        (&crate::hygon_dcu::DcuDetector::new(), "hygon-dcu-attester"),
        #[cfg(feature = "nvidia-attester")]
        (&crate::nvidia::NvDetector::new(), "nvidia-attester"),
        #[cfg(feature = "nvidia-dpu-attester")]
        (
            &crate::nvidia_dpu::NvidiaDpuDetector::new(),
            "nvidia-dpu-attester",
        ),
    ];
    static STATIC_DETECTORS: &[(&dyn TeeDetector, &str)] = DETECTORS;

    #[test]
    fn detectors_support_const_and_static_lists() {
        for &(detector, name) in STATIC_DETECTORS {
            assert_eq!(detector.get_attester_name(), name);
            let expected_tee = match name {
                "sample-attester" => Tee::Sample,
                "sample-device-attester" => Tee::SampleDevice,
                "tdx-attester" => Tee::Tdx,
                "sgx-attester" => Tee::Sgx,
                "az-snp-vtpm-attester" => Tee::AzSnpVtpm,
                "az-tdx-vtpm-attester" => Tee::AzTdxVtpm,
                "snp-attester" => Tee::Snp,
                "csv-attester" => Tee::Csv,
                "cca-attester" => Tee::Cca,
                "se-attester" => Tee::Se,
                "tpm-attester" => Tee::Tpm,
                "hygon-dcu-attester" => Tee::HygonDcu,
                "nvidia-attester" => Tee::Nvidia,
                "nvidia-dpu-attester" => Tee::NvidiaDpu,
                _ => panic!("unexpected detector name: {name}"),
            };
            assert_eq!(detector.get_tee(), expected_tee);
        }
    }

    #[tokio::test]
    async fn sample_detector_returns_usable_attesters_repeatedly() {
        let detector = crate::sample::SampleDetector::new();
        for _ in 0..2 {
            let attester = detector.detect_tee().unwrap().unwrap();
            let evidence = attester.get_evidence(vec![1, 2, 3]).await.unwrap();
            assert_eq!(evidence["report_data"], "AQID");
            assert_eq!(evidence["svn"], "1");
        }
    }

    #[tokio::test]
    async fn sample_device_detector_respects_opt_in() {
        let detector = crate::sample_device::SampleDeviceDetector::new();
        let attester = detector.detect_tee().unwrap();
        assert_eq!(
            attester.is_some(),
            std::env::var("ENABLE_SAMPLE_DEVICE").is_ok()
        );
        if let Some(attester) = attester {
            let evidence = attester.get_evidence(vec![1, 2, 3]).await.unwrap();
            assert_eq!(evidence["report_data"], "AQID");
            assert_eq!(evidence["svn"], "2");
        }
    }
}
