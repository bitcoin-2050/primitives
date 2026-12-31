// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The constants that come from another rule, against that rule.

use bitcoin2050_primitives::constants::{COIN_SATS, MAX_MONEY_SATS};

/// The first blocks created 50 bitcoins each, and this is halved every 210,000 blocks.
#[test]
fn derived_the_greatest_amount_is_what_the_blocks_create_in_all_rounded_up_to_a_bitcoin() {
    const FIRST_SUBSIDY_SATS: i64 = 50 * COIN_SATS;
    const BLOCKS_BETWEEN_HALVINGS: i64 = 210_000;
    let mut created_sats = 0;
    let mut subsidy_sats = FIRST_SUBSIDY_SATS;
    while subsidy_sats > 0 {
        created_sats += subsidy_sats * BLOCKS_BETWEEN_HALVINGS;
        subsidy_sats /= 2;
    }
    let whole_bitcoins = (created_sats + COIN_SATS - 1) / COIN_SATS;
    assert_eq!(MAX_MONEY_SATS, whole_bitcoins * COIN_SATS);
}
