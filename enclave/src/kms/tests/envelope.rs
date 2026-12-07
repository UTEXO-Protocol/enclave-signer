//! Tests of the Recipient envelope (`kms-recipient`).
//!
//! The tests build the recipient envelope as KMS does (RSAES-OAEP-SHA-256 key
//! transport, AES-256-CBC content) and open it with `recipient::open_envelope`.

use aes::cipher::{block_padding::Pkcs7, BlockModeEncrypt, KeyIvInit};
use cms::cert::x509::der::asn1::{OctetString, SetOfVec};
use cms::cert::x509::der::oid::{db::rfc5912, AssociatedOid, ObjectIdentifier};
use cms::cert::x509::der::{Any, Decode, Encode};
use cms::cert::x509::ext::pkix::SubjectKeyIdentifier;
use cms::cert::x509::spki::AlgorithmIdentifierOwned;
use cms::content_info::{CmsVersion, ContentInfo};
use cms::enveloped_data::{
    EncryptedContentInfo, EnvelopedData, KeyTransRecipientInfo, RecipientIdentifier, RecipientInfo,
    RecipientInfos,
};
use pkcs1::RsaOaepParams;
use rsa::sha2::Sha256;
use rsa::{PrivateKey, PublicKey};

use super::super::recipient::{
    open_envelope, ID_AES_256_CBC, ID_DATA, ID_ENVELOPED_DATA, ID_RSAES_OAEP, MAX_ENVELOPE_BYTES,
};
use super::*;

/// SHA-256 identifier for the CMS encoder's ASN.1 types.
struct Sha256Oid;

impl AssociatedOid for Sha256Oid {
    const OID: ObjectIdentifier = rfc5912::ID_SHA_256;
}

/// Key generation is slow, so the tests share one key.
fn recipient_key() -> PrivateKey {
    use std::sync::OnceLock;
    static KEY: OnceLock<PrivateKey> = OnceLock::new();
    KEY.get_or_init(|| PrivateKey::new(&mut getrandom::SysRng, RECIPIENT_RSA_BITS).unwrap())
        .clone()
}

/// Seal `plaintext` to `public_key` the way KMS does for a Recipient.
fn seal(public_key: &PublicKey, plaintext: &[u8]) -> Vec<u8> {
    let mut cek = [0u8; 32];
    let mut iv = [0u8; 16];
    getrandom::fill(&mut cek).unwrap();
    getrandom::fill(&mut iv).unwrap();
    let ciphertext = cbc::Encryptor::<aes::Aes256>::new(&cek.into(), &iv.into())
        .encrypt_padded_vec::<Pkcs7>(plaintext);
    let wrapped_key = public_key.oaep_encrypt::<Sha256>(&cek).unwrap();
    let ktri = KeyTransRecipientInfo {
        version: CmsVersion::V2,
        rid: RecipientIdentifier::SubjectKeyIdentifier(SubjectKeyIdentifier(
            OctetString::new(vec![0u8; 20]).unwrap(),
        )),
        key_enc_alg: AlgorithmIdentifierOwned {
            oid: ID_RSAES_OAEP,
            parameters: Some(Any::encode_from(&RsaOaepParams::new::<Sha256Oid>()).unwrap()),
        },
        enc_key: OctetString::new(wrapped_key).unwrap(),
    };
    let enveloped = EnvelopedData {
        version: CmsVersion::V2,
        originator_info: None,
        recip_infos: RecipientInfos(SetOfVec::try_from(vec![RecipientInfo::Ktri(ktri)]).unwrap()),
        encrypted_content: EncryptedContentInfo {
            content_type: ID_DATA,
            content_enc_alg: AlgorithmIdentifierOwned {
                oid: ID_AES_256_CBC,
                parameters: Some(
                    Any::encode_from(&OctetString::new(iv.to_vec()).unwrap()).unwrap(),
                ),
            },
            encrypted_content: Some(OctetString::new(ciphertext).unwrap()),
        },
        unprotected_attrs: None,
    };
    ContentInfo {
        content_type: ID_ENVELOPED_DATA,
        content: Any::encode_from(&enveloped).unwrap(),
    }
    .to_der()
    .unwrap()
}

#[test]
fn recipient_envelope_round_trips_and_rejects_every_deviation() {
    let key = recipient_key();
    let public_key = key.to_public_key();
    let seed = [7u8; 64];

    let envelope = seal(&public_key, &seed);
    assert_eq!(open_envelope(&key, &envelope).unwrap().as_slice(), &seed);

    // A different recipient key: the OAEP unwrap fails closed.
    let other = PrivateKey::new(&mut getrandom::SysRng, RECIPIENT_RSA_BITS).unwrap();
    assert!(open_envelope(&other, &envelope).is_err());

    // Bounds and framing.
    assert!(open_envelope(&key, &[]).is_err());
    assert!(open_envelope(&key, &vec![0x30; MAX_ENVELOPE_BYTES + 1]).is_err());
    assert!(open_envelope(&key, &envelope[..envelope.len() - 1]).is_err());

    // CBC carries no integrity check. A flipped last byte garbles the padding
    // block, and about one garbled block in 256 still ends in valid padding.
    // The content then has another length, so the rule that refuses a flipped
    // envelope is the seed length rule of `Recipient::open`.
    let recipient = Recipient {
        key: key.clone(),
        info: aws_sdk_kms::types::RecipientInfo::builder().build(),
    };
    let opened = recipient.open(Some(&Blob::new(envelope.clone())));
    assert_eq!(*opened.unwrap(), seed);
    let mut flipped = envelope.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;
    assert!(recipient.open(Some(&Blob::new(flipped))).is_err());
    // Content that is not exactly one seed is refused, and so is no envelope.
    for content in [&seed[..SEED_BYTES - 1], &[7u8; SEED_BYTES + 1][..]] {
        let sealed = Blob::new(seal(&public_key, content));
        assert_eq!(
            open_envelope(&key, sealed.as_ref()).unwrap().len(),
            content.len()
        );
        assert!(recipient.open(Some(&sealed)).is_err());
    }
    assert!(recipient.open(None).is_err());

    // Not EnvelopedData at all.
    let signed = ContentInfo {
        content_type: cms::cert::x509::der::asn1::ObjectIdentifier::new_unwrap(
            "1.2.840.113549.1.7.2",
        ),
        content: Any::encode_from(&OctetString::new(vec![1]).unwrap()).unwrap(),
    }
    .to_der()
    .unwrap();
    assert!(open_envelope(&key, &signed).is_err());

    // Wrong algorithms are rejected before the private key is touched.
    let rewrite = |edit: &dyn Fn(&mut EnvelopedData)| {
        let info = ContentInfo::from_der(&envelope).unwrap();
        let mut enveloped: EnvelopedData = info.content.decode_as().unwrap();
        edit(&mut enveloped);
        ContentInfo {
            content_type: ID_ENVELOPED_DATA,
            content: Any::encode_from(&enveloped).unwrap(),
        }
        .to_der()
        .unwrap()
    };
    let with_ktri = |enveloped: &mut EnvelopedData, edit: &dyn Fn(&mut KeyTransRecipientInfo)| {
        let mut infos: Vec<RecipientInfo> = enveloped.recip_infos.0.iter().cloned().collect();
        if let RecipientInfo::Ktri(ktri) = &mut infos[0] {
            edit(ktri);
        }
        enveloped.recip_infos = RecipientInfos(SetOfVec::try_from(infos).unwrap());
    };
    let pkcs1 = rewrite(&|e| {
        with_ktri(e, &|k| {
            k.key_enc_alg = AlgorithmIdentifierOwned {
                oid: cms::cert::x509::der::asn1::ObjectIdentifier::new_unwrap(
                    "1.2.840.113549.1.1.1",
                ),
                parameters: None,
            }
        })
    });
    assert!(open_envelope(&key, &pkcs1).is_err());
    let oaep_sha1 = rewrite(&|e| {
        with_ktri(e, &|k| {
            k.key_enc_alg.parameters = Some(Any::encode_from(&RsaOaepParams::default()).unwrap())
        })
    });
    assert!(open_envelope(&key, &oaep_sha1).is_err());
    let aes128 = rewrite(&|e| {
        e.encrypted_content.content_enc_alg.oid =
            cms::cert::x509::der::asn1::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.2")
    });
    assert!(open_envelope(&key, &aes128).is_err());
    let no_iv = rewrite(&|e| e.encrypted_content.content_enc_alg.parameters = None);
    assert!(open_envelope(&key, &no_iv).is_err());
    let no_content = rewrite(&|e| e.encrypted_content.encrypted_content = None);
    assert!(open_envelope(&key, &no_content).is_err());
    let two_recipients = rewrite(&|e| {
        let first = e.recip_infos.0.iter().next().unwrap().clone();
        let mut second = first.clone();
        if let RecipientInfo::Ktri(ktri) = &mut second {
            ktri.version = CmsVersion::V0;
        }
        e.recip_infos = RecipientInfos(SetOfVec::try_from(vec![first, second]).unwrap());
    });
    assert!(open_envelope(&key, &two_recipients).is_err());
}

/// KMS returns `CiphertextForRecipient` as streaming BER: indefinite lengths
/// and chunked encrypted content. A DER-only decode rejects it.
#[test]
fn recipient_envelope_accepts_streaming_ber_from_kms() {
    let key = recipient_key();
    let seed = [9u8; 64];
    let der = seal(&key.to_public_key(), &seed);
    let ber = super::super::ber::test_support::to_streaming_ber(&der);
    assert_ne!(ber, der);
    assert!(
        ContentInfo::from_der(&ber).is_err(),
        "strict DER must reject the BER form"
    );
    assert_eq!(open_envelope(&key, &ber).unwrap().as_slice(), &seed);
    // A missing end-of-contents marker is refused.
    assert!(open_envelope(&key, &ber[..ber.len() - 2]).is_err());
}
