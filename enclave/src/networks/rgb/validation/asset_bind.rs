//! The asset a burn validation expects: the operator-pinned `RGB_ASSET_ID`.

use crate::config::BridgeConfig;
use crate::error::EnclaveError;
use crate::error::Result;

/// The asset id a burn validation must find: the `RGB_ASSET_ID` pin. A request
/// cannot choose it. rgb-lib refuses a consignment of another asset before it
/// reads anything the consignment selects. An enclave with no pin refuses.
pub fn pinned_asset(cfg: &BridgeConfig) -> Result<&str> {
    if cfg.rgb_asset_id.is_empty() {
        return Err(EnclaveError::CrossCheck(
            "asset-identity pin missing: RGB_ASSET_ID is not configured - refusing to validate \
             a burn of an unpinned asset"
                .into(),
        ));
    }
    Ok(cfg.rgb_asset_id.as_str())
}
