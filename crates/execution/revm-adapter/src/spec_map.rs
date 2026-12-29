// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use cfx_vm_types::Spec;
use revm_primitives::hardfork::SpecId;

/// Maps a Conflux [`Spec`] to the closest REVM [`SpecId`].
///
/// Phase 2 handles all Conflux CIP gating and gas schedules directly in
/// `cfx_instruction_table`, while `spec_to_revm_spec_id` provides
/// `SpecId >= ISTANBUL` for the remaining standard opcodes.
pub fn spec_to_revm_spec_id(spec: &Spec) -> SpecId {
    if spec.cip166 {
        SpecId::OSAKA
    } else if spec.cip7702 {
        SpecId::PRAGUE
    } else if spec.cancun_opcodes {
        SpecId::CANCUN
    } else if spec.cip119 {
        SpecId::SHANGHAI
    } else if spec.cip1559 {
        SpecId::LONDON
    } else if spec.cip645.eip_cold_warm_access {
        SpecId::BERLIN
    } else {
        SpecId::ISTANBUL
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blank_spec() -> Spec {
        let mut spec = Spec::new_spec_for_test();
        spec.cip166 = false;
        spec.cip7702 = false;
        spec.cancun_opcodes = false;
        spec.cip119 = false;
        spec.cip1559 = false;
        spec.cip645.eip_cold_warm_access = false;
        spec
    }

    #[test]
    fn maps_hardforks_in_descending_order() {
        let mut spec = blank_spec();
        assert_eq!(spec_to_revm_spec_id(&spec), SpecId::ISTANBUL);

        spec.cip645.eip_cold_warm_access = true;
        assert_eq!(spec_to_revm_spec_id(&spec), SpecId::BERLIN);

        spec.cip1559 = true;
        assert_eq!(spec_to_revm_spec_id(&spec), SpecId::LONDON);

        spec.cip119 = true;
        assert_eq!(spec_to_revm_spec_id(&spec), SpecId::SHANGHAI);

        spec.cancun_opcodes = true;
        assert_eq!(spec_to_revm_spec_id(&spec), SpecId::CANCUN);

        spec.cip7702 = true;
        assert_eq!(spec_to_revm_spec_id(&spec), SpecId::PRAGUE);

        spec.cip166 = true;
        assert_eq!(spec_to_revm_spec_id(&spec), SpecId::OSAKA);
    }
}
