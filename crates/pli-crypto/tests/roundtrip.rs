#[test]
fn text_encrypted_to_a_fresh_identity_decrypts_with_its_secret_key() {
    let identity = pli_crypto::generate_identity();

    let ciphertext =
        pli_crypto::encrypt(&identity.public, "mot de passe FTP é 🔐".as_bytes()).unwrap();

    assert!(identity.secret.starts_with("AGE-SECRET-KEY-PQ-1"));
    assert!(ciphertext.starts_with(b"age-encryption.org/v1\n"));
    assert_eq!(
        pli_crypto::decrypt(&identity.secret, &ciphertext).unwrap(),
        "mot de passe FTP é 🔐".as_bytes()
    );
}

#[test]
fn decrypting_with_another_identity_fails() {
    let sender = pli_crypto::generate_identity();
    let stranger = pli_crypto::generate_identity();
    let ciphertext = pli_crypto::encrypt(&sender.public, b"secret").unwrap();

    assert!(pli_crypto::decrypt(&stranger.secret, &ciphertext).is_err());
}

#[test]
fn a_truncated_or_altered_secret_key_is_not_a_valid_identity() {
    let identity = pli_crypto::generate_identity();
    let truncated = &identity.secret[..identity.secret.len() - 1];
    let mut altered = identity.secret.clone();
    let last = altered.pop().unwrap();
    altered.push(if last == 'Q' { 'P' } else { 'Q' });

    assert!(pli_crypto::is_valid_identity(&identity.secret));
    assert!(!pli_crypto::is_valid_identity(truncated));
    assert!(!pli_crypto::is_valid_identity(&altered));
}

#[test]
fn a_passphrase_protected_secret_needs_both_the_link_key_and_the_passphrase() {
    let identity = pli_crypto::generate_identity();
    let stranger = pli_crypto::generate_identity();

    let ciphertext =
        pli_crypto::encrypt_with_passphrase(&identity.public, "cheval agrafe", b"secret").unwrap();

    assert!(ciphertext.starts_with(b"age-encryption.org/v1\n"));
    assert_eq!(
        pli_crypto::decrypt_with_passphrase(&identity.secret, "cheval agrafe", &ciphertext)
            .unwrap(),
        b"secret"
    );
    assert!(pli_crypto::decrypt_with_passphrase(&identity.secret, "cheval", &ciphertext).is_err());
    assert!(
        pli_crypto::decrypt_with_passphrase(&stranger.secret, "cheval agrafe", &ciphertext)
            .is_err()
    );
    assert!(
        !pli_crypto::decrypt(&identity.secret, &ciphertext)
            .unwrap()
            .windows(6)
            .any(|w| w == b"secret")
    );
}

#[test]
fn the_passphrase_token_is_an_hmac_of_the_passphrase_keyed_by_the_link_key() {
    let token = pli_crypto::passphrase_token("AGE-SECRET-KEY-PQ-1EXAMPLE", "cheval agrafe");

    assert_eq!(
        token,
        "7c12ab1264a1baa7cb6bea49180877a6b52b4dc94d352f378349e8bc21731868"
    );
    assert_eq!(
        pli_crypto::token_verifier(token.as_bytes()),
        "82ceb16139531c80b98014e8107c88f2e42c386c8899f20ee9475b8c4994bd39"
    );
}

#[test]
fn the_passphrase_layer_uses_a_fixed_scrypt_work_factor_so_any_device_can_read_it() {
    let identity = pli_crypto::generate_identity();

    let ciphertext =
        pli_crypto::encrypt_with_passphrase(&identity.public, "cheval agrafe", b"secret").unwrap();

    let inner = pli_crypto::decrypt(&identity.secret, &ciphertext).unwrap();
    let stanza = String::from_utf8_lossy(&inner)
        .lines()
        .find(|line| line.starts_with("-> scrypt "))
        .map(str::to_owned)
        .unwrap();
    assert!(stanza.ends_with(" 16"), "{stanza}");
}

#[test]
fn text_encrypted_for_a_member_and_the_rescue_key_decrypts_with_either() {
    let member = pli_crypto::generate_identity();
    let rescue = pli_crypto::generate_identity();
    let stranger = pli_crypto::generate_identity();

    let ciphertext =
        pli_crypto::encrypt_for(&[&member.public, &rescue.public], b"identifiants FTP").unwrap();

    assert_eq!(
        pli_crypto::decrypt(&member.secret, &ciphertext).unwrap(),
        b"identifiants FTP"
    );
    assert_eq!(
        pli_crypto::decrypt(&rescue.secret, &ciphertext).unwrap(),
        b"identifiants FTP"
    );
    assert!(pli_crypto::decrypt(&stranger.secret, &ciphertext).is_err());
}

#[test]
fn encrypting_for_a_list_holding_an_invalid_key_fails() {
    let member = pli_crypto::generate_identity();

    assert!(pli_crypto::encrypt_for(&[&member.public, "age1pq1nope"], b"x").is_err());
    assert!(pli_crypto::encrypt_for(&[], b"x").is_err());
}
