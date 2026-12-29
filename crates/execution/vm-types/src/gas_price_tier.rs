// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

#[derive(PartialEq, Clone, Copy)]
pub enum GasPriceTier {
    /// 0 Zero
    Zero,
    /// 2 Quick
    Base,
    /// 3 Fastest
    VeryLow,
    /// 5 Fast
    Low,
    /// 8 Mid
    Mid,
    /// 10 Slow
    High,
    /// 20 Ext
    Ext,
    /// Multiparam or otherwise special
    Special,
}

impl GasPriceTier {
    /// Returns the index in schedule for specific `GasPriceTier`
    pub const fn idx(&self) -> usize {
        match self {
            &GasPriceTier::Zero => 0,
            &GasPriceTier::Base => 1,
            &GasPriceTier::VeryLow => 2,
            &GasPriceTier::Low => 3,
            &GasPriceTier::Mid => 4,
            &GasPriceTier::High => 5,
            &GasPriceTier::Ext => 6,
            &GasPriceTier::Special => 7,
        }
    }
}
