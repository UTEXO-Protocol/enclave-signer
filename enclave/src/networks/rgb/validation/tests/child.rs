//! A validator child of this test binary validates as this process does: it
//! reads each burn the same, and refuses each consignment with the same error.

use std::cell::Cell;
use std::num::NonZeroU32;
use std::sync::Mutex;

use super::*;
use crate::config::DEFAULT_SPV_MIN_CONFIRMATIONS;
use crate::networks::rgb::spv::{Checkpoint, HeaderChain, Network};
use crate::networks::rgb::spv_crosscheck::{buried_header_within, safe_height};
use crate::test_support::{chain_with_witnesses, far_deadline};

const MIB: u64 = 1024 * 1024;

/// One validation in this process and one in a child, with the same
/// resolvers and the values in force of the calling test.
fn here_and_in_child(
    bytes: &[u8],
    headers: &dyn BuriedHeaders,
    lists: &ListAccess<'_>,
) -> (Result<ValidatedConsignment>, Result<ValidatedConsignment>) {
    let validator = validator();
    let here = validator.validate_consignment(bytes, Some(&bind_all), headers, lists);
    let limits = crate::limits::get();
    let there = validator.validate_in_child(
        bytes,
        Some(&bind_all),
        headers,
        lists,
        &limits,
        far_deadline(),
    );
    (here, there)
}

/// The enclave chain as the burn path serves it: buried headers up to the
/// safe height that it reads once.
struct Served<'a> {
    chain: &'a Mutex<HeaderChain>,
    safe: Option<NonZeroU32>,
}

impl<'a> Served<'a> {
    fn new(chain: &'a Mutex<HeaderChain>) -> Self {
        let safe = safe_height(&chain.lock().unwrap(), DEFAULT_SPV_MIN_CONFIRMATIONS);
        Self { chain, safe }
    }
}

impl BuriedHeaders for Served<'_> {
    fn buried_header(&self, height: u32) -> Result<bitcoin::block::Header> {
        let chain = self.chain.lock().unwrap();
        buried_header_within(&chain, height, self.safe, DEFAULT_SPV_MIN_CONFIRMATIONS)
    }

    fn safe_height(&self) -> Option<NonZeroU32> {
        self.safe
    }
}

/// A plain burn, a burn of two mints and a listed burn read the same in a
/// child as here. Only the transitions by witness stay empty.
#[test]
fn a_burn_validated_in_the_child_reads_as_in_process() {
    let unrelated = [RejectListEntry {
        opout: OpoutKey {
            op: [0x99; 32],
            ty: 4000,
            no: 0,
        },
        reject: true,
    }];
    let reads = Cell::new(0);
    let read = |list: &RejectListContract| {
        reads.set(reads.get() + 1);
        assert_eq!(list.address, LIST);
        Ok(RejectListLog {
            entries: unrelated.to_vec(),
            finalized: unrelated.len(),
        })
    };
    let cases: [(&str, Vec<u8>, RejectListReader<'_>); 3] = [
        ("a plain burn", burn_bytes(), &empty_list),
        (
            "a burn of two mints",
            burn_of_two_mints().consignment(),
            &empty_list,
        ),
        ("a listed burn", listed_burn().0.consignment(), &read),
    ];
    for (case, bytes, read) in cases {
        let asset = asset_of(&bytes);
        let lists = ListAccess {
            asset_id: &asset,
            read: Some(read),
        };
        let chain = mined(&witness_ids(&bytes));
        let (here, there) = here_and_in_child(&bytes, &chain, &lists);
        let (here, there) = (here.expect(case), there.expect(case));
        assert_same(&there, &here);
    }
    assert_eq!(reads.get(), 2, "the list is read here and for the child");
}

/// Two witness blocks at one height pass the checks the enclave runs on the
/// child's verdict, and read as in process.
#[test]
fn a_burn_whose_witnesses_share_a_block_reads_the_same_in_the_child() {
    let (bytes, chain, ..) = super::shapes::burn_in_a_shared_block();
    let (here, there) = here_and_in_child(&bytes, &chain, &open_lists(&asset_of(&bytes)));
    let (here, there) = (here.unwrap(), there.expect("the verdict passes"));
    assert_same(&there, &here);
}

/// Each refusal comes back from a child with the code and the text it has
/// here: a refusal of the child's own, or an error the enclave keeps.
#[test]
fn a_refusal_through_the_child_matches_the_refusal_in_process() {
    let check = |case: &str,
                 bytes: &[u8],
                 headers: &dyn BuriedHeaders,
                 lists: &ListAccess<'_>,
                 code: u32| {
        let (here, there) = here_and_in_child(bytes, headers, lists);
        let (here, there) = (here.expect_err(case), there.expect_err(case));
        assert_eq!(there.to_string(), here.to_string(), "{case}");
        let codes = (here.error_code(), there.error_code());
        assert_eq!(codes, (code, code), "{case}: {there}");
    };
    let unmined = MinedBlocks::of(&[]);
    let invalid = b"not-a-consignment";
    check(
        "invalid bytes",
        invalid,
        &unmined,
        &open_lists(&asset_of(invalid)),
        3,
    );
    let v0 = include_bytes!("../../../../../tests/fixtures/v0_bfa_burn.rgbc");
    check("a V0 file", v0, &unmined, &open_lists(&asset_of(v0)), 3);

    let bytes = burn_bytes();
    let ids = witness_ids(&bytes);
    let burn = *ids.last().unwrap();
    let foreign = ListAccess {
        asset_id: &asset_of(&listed_burn().0.consignment()),
        read: None,
    };
    check("a foreign asset", &bytes, &mined(&ids), &foreign, 3);
    let unproven = reproven(&bytes, |txid, proof| {
        if txid == burn {
            *proof = None;
        }
    });
    check(
        "an unproven witness",
        &unproven,
        &mined(&ids),
        &open_lists(&asset_of(&bytes)),
        3,
    );

    // The burn is proven at a height above the tip of the enclave chain.
    let display: Vec<[u8; 32]> = ids.iter().copied().map(display_bytes).collect();
    let enclave = chain_with_witnesses(&display, DEFAULT_SPV_MIN_CONFIRMATIONS - 1);
    let above = reproven(&bytes, |txid, proof| {
        if txid == burn {
            proof.as_mut().unwrap().block_height = NonZeroU32::new(900_000).unwrap();
        }
    });
    let served = Served::new(&enclave);
    check(
        "a header above the tip",
        &above,
        &served,
        &open_lists(&asset_of(&above)),
        9,
    );
    // The checkpoint is above every proof, so the chain has no such header.
    let checkpoint = Mutex::new(HeaderChain::new(
        Network::Regtest,
        Checkpoint {
            height: 100,
            hash: [0; 32],
            bits: 0x207f_ffff,
            time: 1_700_000_000,
            is_real: false,
            chain_work: None,
        },
    ));
    let served = Served::new(&checkpoint);
    check(
        "a header below the checkpoint",
        &bytes,
        &served,
        &open_lists(&asset_of(&bytes)),
        3,
    );

    let (history, right, ..) = listed_burn();
    let rejected = [RejectListEntry {
        opout: key(right.opout),
        reject: true,
    }];
    let read = |_: &RejectListContract| {
        Ok(RejectListLog {
            entries: rejected.to_vec(),
            finalized: rejected.len(),
        })
    };
    let listed = history.consignment();
    let lists = ListAccess {
        asset_id: &asset_of(&listed),
        read: Some(&read),
    };
    let chain = mined(&witness_ids(&listed));
    check("a burn the list rejects", &listed, &chain, &lists, 3);
}

/// A reject list longer than a request frame reaches the child, which reads
/// its answer under the cap of the list limit.
#[test]
fn a_reject_list_longer_than_a_request_frame_reaches_the_child() {
    let entries = 40_000u32;
    crate::limits::change_for_test(|l| {
        l.max_message_bytes = MIB;
        l.max_reject_list_entries = entries.into();
    });
    let unrelated: Vec<RejectListEntry> = (0..entries)
        .map(|n| {
            let mut op = [0x99; 32];
            op[..4].copy_from_slice(&n.to_be_bytes());
            RejectListEntry {
                opout: OpoutKey {
                    op,
                    ty: 4000,
                    no: 0,
                },
                reject: true,
            }
        })
        .collect();
    let packed = unrelated.len() * super::super::ipc::ENTRY_RECORD_BYTES;
    assert!(packed as u64 > MIB, "{packed} bytes of list");
    let log = RejectListLog {
        finalized: unrelated.len(),
        entries: unrelated,
    };
    let read = |_: &RejectListContract| Ok(log.clone());
    let bytes = listed_burn().0.consignment();
    let lists = ListAccess {
        asset_id: &asset_of(&bytes),
        read: Some(&read),
    };
    let chain = mined(&witness_ids(&bytes));
    let (here, there) = here_and_in_child(&bytes, &chain, &lists);
    assert_same(&there.unwrap(), &here.unwrap());
}

/// A decode that the enclave runs while the child of the request waits for a
/// reject list goes to that child, over the same socket: the child decodes
/// the RPC response inside its wait, then ends its validation as here.
#[test]
fn a_decode_during_a_list_read_goes_to_the_waiting_child() {
    use super::super::session::{self, decode_first, with_request_child, DecodeInput};
    let bytes = listed_burn().0.consignment();
    let pids = std::cell::RefCell::new(Vec::new());
    let read = |_: &RejectListContract| {
        decode_first(DecodeInput::EvmResponse {
            status: 200,
            body: prost::bytes::Bytes::from_static(br#"{"jsonrpc":"2.0","id":0,"result":"0x"}"#),
            methods: vec!["eth_call".into()],
            ends_by: None,
        })?;
        pids.borrow_mut().push(session::request_child_pid());
        Ok(RejectListLog::default())
    };
    let lists = ListAccess {
        asset_id: &asset_of(&bytes),
        read: Some(&read),
    };
    let chain = mined(&witness_ids(&bytes));
    let validator = validator();
    let here = validator
        .validate_consignment(
            &bytes,
            Some(&bind_all),
            &chain,
            &open_lists(&asset_of(&bytes)),
        )
        .unwrap();
    let (there, child) =
        with_request_child(session::default_program().ok(), far_deadline(), || {
            let there = validator.validate_in_child(
                &bytes,
                Some(&bind_all),
                &chain,
                &lists,
                &crate::limits::get(),
                far_deadline(),
            );
            (there, session::request_child_pid())
        });
    assert_same(&there.unwrap(), &here);
    let child = child.expect("the request has a child");
    assert_eq!(
        *pids.borrow(),
        vec![Some(child)],
        "one decode, in the child of the request"
    );
}
