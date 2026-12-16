//! A small upgradeable protocol, like most protocols on Stellar: an admin can
//! upgrade its code, hand over the admin role and change a fee. In the
//! LATTICE demo its admin is a LATTICE account, so `upgrade` and `set_admin`
//! need the post-quantum signature while `set_fee` works with the everyday key.
#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, panic_with_error, Address,
    BytesN, Env,
};

#[cfg(not(feature = "v2"))]
pub const VERSION: u32 = 1;
#[cfg(feature = "v2")]
pub const VERSION: u32 = 2;

#[contracttype]
enum DataKey {
    Admin,
    FeeBps,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum ProtocolError {
    FeeTooHigh = 1,
}

#[contractevent(topics = ["protocol", "upgraded"])]
pub struct Upgraded {
    pub wasm_hash: BytesN<32>,
}

#[contractevent(topics = ["protocol", "admin_changed"])]
pub struct AdminChanged {
    pub new_admin: Address,
}

#[contract]
pub struct DemoProtocol;

fn admin(e: &Env) -> Address {
    e.storage().instance().get(&DataKey::Admin).unwrap()
}

#[contractimpl]
impl DemoProtocol {
    pub fn __constructor(e: Env, admin: Address) {
        e.storage().instance().set(&DataKey::Admin, &admin);
        e.storage().instance().set(&DataKey::FeeBps, &30u32);
    }

    pub fn version() -> u32 {
        VERSION
    }

    pub fn admin(e: Env) -> Address {
        admin(&e)
    }

    pub fn fee_bps(e: Env) -> u32 {
        e.storage().instance().get(&DataKey::FeeBps).unwrap_or(0)
    }

    /// Routine admin action.
    pub fn set_fee(e: Env, fee_bps: u32) {
        admin(&e).require_auth();
        if fee_bps > 1_000 {
            panic_with_error!(&e, ProtocolError::FeeTooHigh);
        }
        e.storage().instance().set(&DataKey::FeeBps, &fee_bps);
    }

    /// Critical admin action: replaces the contract's code.
    pub fn upgrade(e: Env, new_wasm_hash: BytesN<32>) {
        admin(&e).require_auth();
        e.deployer()
            .update_current_contract(soroban_sdk::ContractExecutable::Wasm(new_wasm_hash.clone()));
        Upgraded {
            wasm_hash: new_wasm_hash,
        }
        .publish(&e);
    }

    /// Critical admin action: hands over control.
    pub fn set_admin(e: Env, new_admin: Address) {
        admin(&e).require_auth();
        e.storage().instance().set(&DataKey::Admin, &new_admin);
        AdminChanged { new_admin }.publish(&e);
    }
}
