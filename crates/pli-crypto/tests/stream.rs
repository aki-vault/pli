use pli_crypto::StreamEncryptor;

const MIB: usize = 1024 * 1024;

fn sample(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 251) as u8).collect()
}

#[test]
fn a_file_encrypted_piece_by_piece_is_a_standard_age_file() {
    let identity = pli_crypto::generate_identity();
    let plaintext = sample(3 * MIB + 12_345);
    let mut encryptor = StreamEncryptor::new(&identity.public).unwrap();

    let mut ciphertext = Vec::new();
    for piece in plaintext.chunks(MIB + 7) {
        ciphertext.extend(encryptor.push(piece).unwrap());
    }
    ciphertext.extend(encryptor.finish().unwrap());

    assert_eq!(
        pli_crypto::decrypt(&identity.secret, &ciphertext).unwrap(),
        plaintext
    );
}

#[test]
fn ciphertext_comes_out_as_plaintext_goes_in() {
    let identity = pli_crypto::generate_identity();
    let mut encryptor = StreamEncryptor::new(&identity.public).unwrap();

    let first = encryptor.push(&sample(2 * MIB)).unwrap();
    let second = encryptor.push(&sample(2 * MIB)).unwrap();

    assert!(first.len() > MIB);
    assert!(second.len() > MIB);
}

#[test]
fn an_empty_file_still_encrypts() {
    let identity = pli_crypto::generate_identity();
    let mut encryptor = StreamEncryptor::new(&identity.public).unwrap();

    let ciphertext = encryptor.finish().unwrap();

    assert_eq!(
        pli_crypto::decrypt(&identity.secret, &ciphertext).unwrap(),
        b""
    );
}

#[test]
fn a_streamed_file_decrypts_from_a_reader() {
    let identity = pli_crypto::generate_identity();
    let plaintext = sample(3 * MIB + 12_345);
    let mut encryptor = StreamEncryptor::new(&identity.public).unwrap();
    let mut ciphertext = encryptor.push(&plaintext).unwrap();
    ciphertext.extend(encryptor.finish().unwrap());

    let mut decrypted = Vec::new();
    std::io::Read::read_to_end(
        &mut pli_crypto::decrypt_reader(&identity.secret, ciphertext.as_slice()).unwrap(),
        &mut decrypted,
    )
    .unwrap();

    assert_eq!(decrypted, plaintext);
}

#[test]
fn a_truncated_stream_fails_instead_of_ending_early() {
    let identity = pli_crypto::generate_identity();
    let mut encryptor = StreamEncryptor::new(&identity.public).unwrap();
    let mut ciphertext = encryptor.push(&sample(MIB)).unwrap();
    ciphertext.extend(encryptor.finish().unwrap());
    ciphertext.truncate(ciphertext.len() - 100);

    let mut reader = pli_crypto::decrypt_reader(&identity.secret, ciphertext.as_slice()).unwrap();

    assert!(std::io::Read::read_to_end(&mut reader, &mut Vec::new()).is_err());
}

#[test]
fn a_file_streamed_to_two_recipients_opens_with_either_key() {
    let member = pli_crypto::generate_identity();
    let rescue = pli_crypto::generate_identity();
    let plaintext = sample(MIB + 3);
    let mut encryptor = StreamEncryptor::for_recipients(&[&member.public, &rescue.public]).unwrap();
    let mut ciphertext = encryptor.push(&plaintext).unwrap();
    ciphertext.extend(encryptor.finish().unwrap());

    assert_eq!(
        pli_crypto::decrypt(&member.secret, &ciphertext).unwrap(),
        plaintext
    );
    assert_eq!(
        pli_crypto::decrypt(&rescue.secret, &ciphertext).unwrap(),
        plaintext
    );
}
