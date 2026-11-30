// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

use anyhow::{Context, Result, bail};
use kbs_types::Tee;

use crate::{BoxedAttester, SharedAttester, TeeDetector};

/// Attesters selected and initialized once per instance.
#[derive(Clone)]
pub struct Attesters {
    primary: SharedAttester,
    additional: Box<[SharedAttester]>,
}

impl Attesters {
    // No runtime allocation or resource initialization for detector candidates.
    const PRIMARY_DETECTORS: &'static [&'static dyn TeeDetector] = &[
        #[cfg(feature = "tdx-attester")]
        &crate::tdx::TdxDetector::new(),
        #[cfg(feature = "sgx-attester")]
        &crate::sgx_dcap::SgxDcapDetector::new(),
        #[cfg(feature = "az-tdx-vtpm-attester")]
        &crate::az_tdx_vtpm::AzTdxVtpmDetector::new(),
        #[cfg(feature = "az-snp-vtpm-attester")]
        &crate::az_snp_vtpm::AzSnpVtpmDetector::new(),
        #[cfg(feature = "snp-attester")]
        &crate::snp::SnpDetector::new(),
        #[cfg(feature = "csv-attester")]
        &crate::csv::CsvDetector::new(),
        #[cfg(feature = "cca-attester")]
        &crate::cca::CcaDetector::new(),
        #[cfg(feature = "se-attester")]
        &crate::se::SeDetector::new(),
        #[cfg(feature = "tpm-attester")]
        &crate::tpm::TpmDetector::new(),
        &crate::sample::SampleDetector::new(),
    ];

    const ADDITIONAL_DETECTORS: &'static [&'static dyn TeeDetector] = &[
        #[cfg(feature = "nvidia-attester")]
        &crate::nvidia::NvDetector::new(),
        &crate::sample_device::SampleDeviceDetector::new(),
        #[cfg(feature = "hygon-dcu-attester")]
        &crate::hygon_dcu::DcuDetector::new(),
        // Additional TPM evidence is not applicable in Azure or with TDX.
        #[cfg(all(
            feature = "tpm-attester",
            not(feature = "tdx-attester"),
            not(feature = "az-snp-vtpm-attester"),
            not(feature = "az-tdx-vtpm-attester")
        ))]
        &crate::tpm::TpmDetector::new(),
        // DPU evidence is explicit-only; retain the detector for compiled names.
        #[cfg(feature = "nvidia-dpu-attester")]
        &crate::nvidia_dpu::NvidiaDpuDetector::new(),
    ];

    /// Select and initialize the primary and additional attesters together.
    pub fn new() -> Result<Self> {
        let primary = Self::detect_primary(Self::PRIMARY_DETECTORS)?;
        let additional = Self::detect_additionals(Self::ADDITIONAL_DETECTORS, primary.get_tee())?
            .into_vec()
            .into_iter()
            .map(SharedAttester::from)
            .collect();
        Ok(Self {
            primary: primary.into(),
            additional,
        })
    }

    /// Borrow the initialized primary attester without cloning its handle.
    pub fn get_primary_attester(&self) -> &SharedAttester {
        &self.primary
    }

    /// Borrow the initialized additional attesters without allocating or cloning.
    pub fn get_additional_attesters(&self) -> &[SharedAttester] {
        &self.additional
    }

    pub fn get_primary_tee(&self) -> Tee {
        self.primary.get_tee()
    }

    pub fn get_additional_tees(&self) -> impl Iterator<Item = Tee> + '_ {
        self.additional.iter().map(|attester| attester.get_tee())
    }

    /// Exact names of compiled detectors, independent of selections.
    pub fn get_compiled_attesters_names() -> Vec<&'static str> {
        let mut names = Vec::new();
        for detector in Self::PRIMARY_DETECTORS
            .iter()
            .chain(Self::ADDITIONAL_DETECTORS)
        {
            let name = detector.get_attester_name();
            if name != "tpm-attester" || !names.contains(&name) {
                names.push(name);
            }
        }
        names
    }

    fn detect_primary(detectors: &[&dyn TeeDetector]) -> Result<BoxedAttester> {
        for detector in detectors {
            let tee = detector.get_tee();
            if let Some(attester) = detector.detect_tee().with_context(|| {
                format!(
                    "Failed to construct primary attester {}",
                    detector.get_attester_name()
                )
            })? {
                if tee == Tee::Tpm {
                    tracing::warn!(
                        "The TPM device was detected, but please note that it is not bound to the TEE, so there may be security risks."
                    );
                }
                if tee == Tee::Sample {
                    tracing::warn!(
                        "No TEE platform detected. Sample Attester will be used.
         If you are expecting to collect evidence from inside a confidential guest,
         either your guest is not configured correctly, or your attestation client
         was not built with support for the platform.

         Verify that your guest is a confidential guest and that your client
         (such as kbs-client or attestation-agent) was built with the feature
         corresponding to your platform.

         Attestation will continue using the fallback sample attester."
                    );
                }
                return Ok(attester);
            }
        }
        bail!("No primary attester detected")
    }

    fn detect_additionals(
        detectors: &[&dyn TeeDetector],
        primary_tee: Tee,
    ) -> Result<Box<[BoxedAttester]>> {
        let mut detected = Vec::new();
        for detector in detectors {
            let tee = detector.get_tee();
            if tee == Tee::NvidiaDpu || (primary_tee == Tee::Tpm && tee == Tee::Tpm) {
                continue;
            }
            if let Some(attester) = detector.detect_tee().with_context(|| {
                format!(
                    "Failed to construct additional attester {}",
                    detector.get_attester_name()
                )
            })? {
                if tee == Tee::Tpm {
                    tracing::warn!(
                        "The TPM device was detected as an additional device, but please note that it is not bound to the TEE, so there may be security risks."
                    );
                }
                detected.push(attester);
            }
        }
        Ok(detected.into_boxed_slice())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::{Attester, TeeEvidence};

    struct RuntimeAttester {
        tee: Tee,
    }

    #[async_trait::async_trait]
    impl Attester for RuntimeAttester {
        fn get_tee(&self) -> Tee {
            self.tee
        }

        async fn get_evidence(&self, _report_data: Vec<u8>) -> Result<TeeEvidence> {
            Ok(serde_json::json!({"tee": format!("{:?}", self.tee)}))
        }
    }

    enum Outcome {
        Absent,
        Present,
        Fail,
    }

    struct Probe<'a> {
        tee: Tee,
        name: &'static str,
        outcome: Outcome,
        calls: &'a Mutex<Vec<&'static str>>,
    }

    impl TeeDetector for Probe<'_> {
        fn get_attester_name(&self) -> &'static str {
            self.name
        }

        fn get_tee(&self) -> Tee {
            self.tee
        }

        fn detect_tee(&self) -> Result<Option<BoxedAttester>> {
            self.calls.lock().unwrap().push(self.name);
            match self.outcome {
                Outcome::Absent => Ok(None),
                Outcome::Present => Ok(Some(Box::new(RuntimeAttester { tee: self.tee }))),
                Outcome::Fail => bail!("initialization failed"),
            }
        }
    }

    #[test]
    fn getters_borrow_initialized_attesters_without_cloning_or_detection() {
        let calls = Mutex::default();
        let primary = Probe {
            tee: Tee::Tdx,
            name: "primary",
            outcome: Outcome::Present,
            calls: &calls,
        };
        let additional = Probe {
            tee: Tee::SampleDevice,
            name: "additional",
            outcome: Outcome::Present,
            calls: &calls,
        };
        let attesters = Attesters {
            primary: primary.detect_tee().unwrap().unwrap().into(),
            additional: vec![SharedAttester::from(
                additional.detect_tee().unwrap().unwrap(),
            )]
            .into_boxed_slice(),
        };
        let first = attesters.get_primary_attester();
        let devices = attesters.get_additional_attesters();
        for _ in 0..2 {
            assert!(std::ptr::eq(first, attesters.get_primary_attester()));
            assert!(std::ptr::eq(devices, attesters.get_additional_attesters()));
            assert_eq!(Arc::strong_count(first), 1);
            assert_eq!(Arc::strong_count(&devices[0]), 1);
            assert_eq!(attesters.get_primary_tee(), Tee::Tdx);
            assert_eq!(
                attesters.get_additional_tees().collect::<Vec<_>>(),
                [Tee::SampleDevice]
            );
        }
        // Callers can explicitly clone handles when they need independent ownership.
        let first = Arc::clone(first);
        let devices = devices.to_vec();
        let cloned = attesters.clone();
        assert!(Arc::ptr_eq(&first, cloned.get_primary_attester()));
        assert!(Arc::ptr_eq(
            &devices[0],
            &cloned.get_additional_attesters()[0]
        ));
        drop(attesters);
        drop(cloned);
        assert_eq!(first.get_tee(), Tee::Tdx);
        assert_eq!(devices[0].get_tee(), Tee::SampleDevice);
        assert_eq!(*calls.lock().unwrap(), ["primary", "additional"]);
    }

    #[test]
    fn additional_tpm_is_skipped_using_selected_primary() {
        let calls = Mutex::default();
        let primary = Probe {
            tee: Tee::Tpm,
            name: "primary",
            outcome: Outcome::Present,
            calls: &calls,
        };
        let additional = Probe {
            tee: Tee::Tpm,
            name: "additional",
            outcome: Outcome::Fail,
            calls: &calls,
        };
        let primary = Attesters::detect_primary(&[&primary]).unwrap();
        let additional = Attesters::detect_additionals(&[&additional], primary.get_tee()).unwrap();
        assert_eq!(primary.get_tee(), Tee::Tpm);
        assert!(additional.is_empty());
        assert_eq!(*calls.lock().unwrap(), ["primary"]);
    }

    #[test]
    fn selection_propagates_initialization_failures() {
        let calls = Mutex::default();
        let primary = Probe {
            tee: Tee::Tdx,
            name: "primary",
            outcome: Outcome::Present,
            calls: &calls,
        };
        let failing = Probe {
            tee: Tee::Nvidia,
            name: "failing",
            outcome: Outcome::Fail,
            calls: &calls,
        };
        assert!(Attesters::detect_primary(&[&failing]).is_err());
        assert_eq!(*calls.lock().unwrap(), ["failing"]);
        calls.lock().unwrap().clear();
        let primary = Attesters::detect_primary(&[&primary]).unwrap();
        assert!(Attesters::detect_additionals(&[&failing], primary.get_tee()).is_err());
        assert_eq!(*calls.lock().unwrap(), ["primary", "failing"]);
    }

    #[test]
    fn primary_detection_repeats_and_returns_distinct_attesters() {
        let calls = Mutex::default();
        let probe = Probe {
            tee: Tee::Tdx,
            name: "selected",
            outcome: Outcome::Present,
            calls: &calls,
        };
        let first = Attesters::detect_primary(&[&probe]).unwrap();
        let second = Attesters::detect_primary(&[&probe]).unwrap();
        assert_eq!(first.get_tee(), Tee::Tdx);
        assert_eq!(second.get_tee(), Tee::Tdx);
        assert!(!std::ptr::eq(first.as_ref(), second.as_ref()));
        assert_eq!(*calls.lock().unwrap(), ["selected", "selected"]);
    }

    #[test]
    fn detector_identity_does_not_probe_hardware() {
        let calls = Mutex::default();
        for tee in [Tee::Tdx, Tee::Tpm, Tee::Sample, Tee::NvidiaDpu] {
            let probe = Probe {
                tee,
                name: "identity-only",
                outcome: Outcome::Fail,
                calls: &calls,
            };
            let detector: &dyn TeeDetector = &probe;
            assert_eq!(detector.get_tee(), tee);
        }
        assert!(calls.lock().unwrap().is_empty());
    }

    #[test]
    fn compiled_detector_identities_preserve_priority_order() {
        let expected_primary = [
            #[cfg(feature = "tdx-attester")]
            Tee::Tdx,
            #[cfg(feature = "sgx-attester")]
            Tee::Sgx,
            #[cfg(feature = "az-tdx-vtpm-attester")]
            Tee::AzTdxVtpm,
            #[cfg(feature = "az-snp-vtpm-attester")]
            Tee::AzSnpVtpm,
            #[cfg(feature = "snp-attester")]
            Tee::Snp,
            #[cfg(feature = "csv-attester")]
            Tee::Csv,
            #[cfg(feature = "cca-attester")]
            Tee::Cca,
            #[cfg(feature = "se-attester")]
            Tee::Se,
            #[cfg(feature = "tpm-attester")]
            Tee::Tpm,
            Tee::Sample,
        ];
        let expected_additional = [
            #[cfg(feature = "nvidia-attester")]
            Tee::Nvidia,
            Tee::SampleDevice,
            #[cfg(feature = "hygon-dcu-attester")]
            Tee::HygonDcu,
            #[cfg(all(
                feature = "tpm-attester",
                not(feature = "tdx-attester"),
                not(feature = "az-snp-vtpm-attester"),
                not(feature = "az-tdx-vtpm-attester")
            ))]
            Tee::Tpm,
            #[cfg(feature = "nvidia-dpu-attester")]
            Tee::NvidiaDpu,
        ];
        assert_eq!(
            Attesters::PRIMARY_DETECTORS
                .iter()
                .map(|detector| detector.get_tee())
                .collect::<Vec<_>>(),
            expected_primary
        );
        assert_eq!(
            Attesters::ADDITIONAL_DETECTORS
                .iter()
                .map(|detector| detector.get_tee())
                .collect::<Vec<_>>(),
            expected_additional
        );
    }

    #[test]
    fn primary_selects_only_the_first_present_platform() {
        let calls = Mutex::default();
        let absent = Probe {
            tee: Tee::Snp,
            name: "absent",
            outcome: Outcome::Absent,
            calls: &calls,
        };
        let selected = Probe {
            tee: Tee::Tdx,
            name: "selected",
            outcome: Outcome::Present,
            calls: &calls,
        };
        let later = Probe {
            tee: Tee::Sample,
            name: "later",
            outcome: Outcome::Present,
            calls: &calls,
        };
        let primary = Attesters::detect_primary(&[&absent, &selected, &later]).unwrap();
        assert_eq!(primary.get_tee(), Tee::Tdx);
        assert_eq!(*calls.lock().unwrap(), ["absent", "selected"]);
    }

    #[test]
    fn primary_construction_failure_never_falls_back() {
        let calls = Mutex::default();
        let failing = Probe {
            tee: Tee::Tdx,
            name: "failing",
            outcome: Outcome::Fail,
            calls: &calls,
        };
        let sample = Probe {
            tee: Tee::Sample,
            name: "sample",
            outcome: Outcome::Present,
            calls: &calls,
        };
        let error = Attesters::detect_primary(&[&failing, &sample])
            .err()
            .expect("construction must fail");
        assert_eq!(
            format!("{error:#}"),
            "Failed to construct primary attester failing: initialization failed"
        );
        assert_eq!(*calls.lock().unwrap(), ["failing"]);
    }

    #[test]
    fn primary_uses_sample_only_after_hardware_is_absent() {
        let calls = Mutex::default();
        let absent = Probe {
            tee: Tee::Tdx,
            name: "absent",
            outcome: Outcome::Absent,
            calls: &calls,
        };
        let sample = Probe {
            tee: Tee::Sample,
            name: "sample",
            outcome: Outcome::Present,
            calls: &calls,
        };
        assert_eq!(
            Attesters::detect_primary(&[&absent, &sample])
                .unwrap()
                .get_tee(),
            Tee::Sample
        );
        assert_eq!(*calls.lock().unwrap(), ["absent", "sample"]);
        assert!(Attesters::detect_primary(&[]).is_err());
    }

    #[test]
    fn additional_selection_skips_dpu_and_primary_tpm_before_probing() {
        let calls = Mutex::default();
        let absent = Probe {
            tee: Tee::Nvidia,
            name: "absent",
            outcome: Outcome::Absent,
            calls: &calls,
        };
        let device = Probe {
            tee: Tee::SampleDevice,
            name: "device",
            outcome: Outcome::Present,
            calls: &calls,
        };
        let tpm = Probe {
            tee: Tee::Tpm,
            name: "tpm",
            outcome: Outcome::Fail,
            calls: &calls,
        };
        let dpu = Probe {
            tee: Tee::NvidiaDpu,
            name: "dpu",
            outcome: Outcome::Fail,
            calls: &calls,
        };
        let detected =
            Attesters::detect_additionals(&[&absent, &device, &tpm, &dpu], Tee::Tpm).unwrap();
        assert_eq!(
            detected
                .iter()
                .map(|attester| attester.get_tee())
                .collect::<Vec<_>>(),
            [Tee::SampleDevice]
        );
        assert_eq!(*calls.lock().unwrap(), ["absent", "device"]);
    }

    #[test]
    fn additional_construction_failure_stops_later_detection() {
        let calls = Mutex::default();
        let failing = Probe {
            tee: Tee::Nvidia,
            name: "failing",
            outcome: Outcome::Fail,
            calls: &calls,
        };
        let later = Probe {
            tee: Tee::SampleDevice,
            name: "later",
            outcome: Outcome::Present,
            calls: &calls,
        };
        assert!(Attesters::detect_additionals(&[&failing, &later], Tee::Sample).is_err());
        assert_eq!(*calls.lock().unwrap(), ["failing"]);
    }

    #[test]
    fn compiled_names_preserve_priority_independent_of_selections() {
        let expected = [
            #[cfg(feature = "tdx-attester")]
            "tdx-attester",
            #[cfg(feature = "sgx-attester")]
            "sgx-attester",
            #[cfg(feature = "az-tdx-vtpm-attester")]
            "az-tdx-vtpm-attester",
            #[cfg(feature = "az-snp-vtpm-attester")]
            "az-snp-vtpm-attester",
            #[cfg(feature = "snp-attester")]
            "snp-attester",
            #[cfg(feature = "csv-attester")]
            "csv-attester",
            #[cfg(feature = "cca-attester")]
            "cca-attester",
            #[cfg(feature = "se-attester")]
            "se-attester",
            #[cfg(feature = "tpm-attester")]
            "tpm-attester",
            "sample-attester",
            #[cfg(feature = "nvidia-attester")]
            "nvidia-attester",
            "sample-device-attester",
            #[cfg(feature = "hygon-dcu-attester")]
            "hygon-dcu-attester",
            #[cfg(feature = "nvidia-dpu-attester")]
            "nvidia-dpu-attester",
        ];
        assert_eq!(Attesters::get_compiled_attesters_names(), expected);
    }

    #[test]
    fn additional_detection_repeats_and_returns_distinct_attesters() {
        let calls = Mutex::default();
        let device = Probe {
            tee: Tee::SampleDevice,
            name: "device",
            outcome: Outcome::Present,
            calls: &calls,
        };
        let tpm = Probe {
            tee: Tee::Tpm,
            name: "tpm",
            outcome: Outcome::Present,
            calls: &calls,
        };
        let first = Attesters::detect_additionals(&[&device, &tpm], Tee::Tdx).unwrap();
        let second = Attesters::detect_additionals(&[&device, &tpm], Tee::Tdx).unwrap();
        for detected in [&first, &second] {
            assert_eq!(
                detected
                    .iter()
                    .map(|attester| attester.get_tee())
                    .collect::<Vec<_>>(),
                [Tee::SampleDevice, Tee::Tpm]
            );
        }
        for (first, second) in first.iter().zip(second.iter()) {
            assert!(!std::ptr::eq(first.as_ref(), second.as_ref()));
        }
        assert_eq!(*calls.lock().unwrap(), ["device", "tpm", "device", "tpm"]);
    }
}
