const SPECIALS: &str = "!#$%&*+-./:;=?@^_~";

fn is_allowed(c: char) -> bool {
    c.is_ascii_alphanumeric() || SPECIALS.contains(c)
}

#[test]
fn a_generated_password_has_the_requested_length_and_a_special_character() {
    for _ in 0..200 {
        let password = pli_crypto::generate_password(20).unwrap();

        assert_eq!(password.chars().count(), 20);
        assert!(password.chars().all(is_allowed), "{password}");
        assert!(password.chars().any(|c| SPECIALS.contains(c)), "{password}");
    }
}

#[test]
fn the_length_is_kept_between_12_and_128_characters() {
    assert_eq!(pli_crypto::generate_password(0).unwrap().len(), 12);
    assert_eq!(pli_crypto::generate_password(11).unwrap().len(), 12);
    assert_eq!(pli_crypto::generate_password(128).unwrap().len(), 128);
    assert_eq!(pli_crypto::generate_password(10_000).unwrap().len(), 128);
}
