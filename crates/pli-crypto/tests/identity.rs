use std::io::Read;

const PASSPHRASE: &str = "correct horse battery staple";

#[test]
fn a_backed_up_key_opens_with_its_passphrase() {
    let identity = pli_crypto::generate_identity();

    let backup = pli_crypto::encrypt_identity(&identity.secret, PASSPHRASE).unwrap();
    let opened = pli_crypto::decrypt_identity(&backup, PASSPHRASE).unwrap();

    assert_eq!(opened.secret, identity.secret);
    assert_eq!(opened.public, identity.public);
}

#[test]
fn a_wrong_passphrase_does_not_open_the_backup() {
    let identity = pli_crypto::generate_identity();
    let backup = pli_crypto::encrypt_identity(&identity.secret, PASSPHRASE).unwrap();

    assert!(pli_crypto::decrypt_identity(&backup, "not the passphrase").is_err());
}

#[test]
fn the_backup_is_a_standard_age_identity_file_under_a_passphrase() {
    let identity = pli_crypto::generate_identity();
    let backup = pli_crypto::encrypt_identity(&identity.secret, PASSPHRASE).unwrap();
    let message = pli_crypto::encrypt(&identity.public, b"for the member").unwrap();

    let file = age::decrypt(
        &age::scrypt::Identity::new(PASSPHRASE.to_owned().into()),
        backup.as_bytes(),
    )
    .unwrap();
    let keys = age::IdentityFile::from_buffer(file.as_slice())
        .unwrap()
        .into_identities()
        .unwrap();

    let mut plaintext = Vec::new();
    age::Decryptor::new(message.as_slice())
        .unwrap()
        .decrypt(keys.iter().map(|key| key.as_ref() as &dyn age::Identity))
        .unwrap()
        .read_to_end(&mut plaintext)
        .unwrap();

    assert!(backup.starts_with("-----BEGIN AGE ENCRYPTED FILE-----"));
    assert_eq!(plaintext, b"for the member");
}
