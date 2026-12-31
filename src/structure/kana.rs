//! The kana gate: a character-level rule the tagger cannot corrupt.
//!
//! Every other rule in this module reads IPADIC's part of speech, and the
//! tagger is exactly what fails on a name it has never seen — `ののかちゃん`
//! came out as 助詞 + 名詞,非自立 + 助詞 + 名詞,接尾,人名. A gate built on those
//! tags would share the blind spot it is meant to catch.
//!
//! This gate does not consult the tagger at all. A maximal hiragana run may
//! survive in the output only if it **decomposes completely** into a closed
//! list of function-word spellings: `来たのか` is `た` + `の` + `か` and stays;
//! `ののかちゃん` fails on `ちゃん`, so the run is masked whole. The list below
//! *is* the kana part of the predicate frame (`する` `た` `ので`), which is why
//! this gate cannot eat the frame it protects.
//!
//! What is left is the **failure set**: kana strings that consist only of
//! function words (`ののか`). Those are grammar as well as names — no
//! morphological rule can separate them — so they are enumerated instead of
//! guessed at: `tests/structure_kana.rs` pins the complete set for the lengths
//! the test can walk, and the union layer and the operator's dictionary are
//! their keepers.
//!
//! The list is a closed constant (like the built-in type table) and a
//! calibration knob, not a model: growing it keeps more common words readable
//! and grows the failure set, shrinking it masks more. The snapshot is what
//! makes that trade visible.

/// Decomposition candidates: function words and the most common function-like
/// kana words, by **spelling**.
///
/// Multi-character entries matter as much as single ones: `ので` and `から`
/// must be insertable as units, or `来たので` would fail and a conjunction
/// would be masked on every run.
pub const KEEP_KANA: &[&str] = &[
    "の",
    "に",
    "を",
    "は",
    "が",
    "と",
    "で",
    "も",
    "や",
    "へ",
    "ね",
    "よ",
    "か",
    "さ",
    "な",
    "ぞ",
    "ぜ",
    "わ",
    "ろ",
    "ば",
    "から",
    "まで",
    "より",
    "だけ",
    "しか",
    "ほど",
    "くらい",
    "ぐらい",
    "など",
    "なんか",
    "なんて",
    "こそ",
    "さえ",
    "ばかり",
    "ので",
    "のに",
    "けど",
    "けれど",
    "けれども",
    "ながら",
    "たり",
    "だり",
    "って",
    "では",
    "には",
    "とは",
    "でも",
    "にも",
    "のが",
    "のは",
    "のも",
    "のを",
    "への",
    "からの",
    "までに",
    "ように",
    "ために",
    "た",
    "だ",
    "です",
    "ます",
    "ませ",
    "まし",
    "ん",
    "ない",
    "ぬ",
    "う",
    "よう",
    "らしい",
    "そう",
    "べき",
    "はず",
    "でしょ",
    "でしょう",
    "だろう",
    "だっ",
    "ましょ",
    "ましょう",
    "なの",
    "なかっ",
    "なけれ",
    "これ",
    "それ",
    "あれ",
    "どれ",
    "ここ",
    "そこ",
    "あそこ",
    "どこ",
    "この",
    "その",
    "あの",
    "どの",
    "こんな",
    "そんな",
    "あんな",
    "どんな",
    "こちら",
    "そちら",
    "あちら",
    "どちら",
    "する",
    "し",
    "され",
    "せ",
    "ある",
    "あり",
    "あっ",
    "いる",
    "い",
    "いっ",
    "なる",
    "なり",
    "なっ",
    "いく",
    "くる",
    "き",
    "こと",
    "もの",
    "ため",
    "ところ",
    "とき",
    "うち",
    "わけ",
    "つもり",
    "ら",
    "ごろ",
    "ころ",
    "ほう",
    "とおり",
    "どおり",
    "まま",
    "ついで",
    "たび",
    "そして",
    "しかし",
    "また",
    "まだ",
    "もう",
    "よく",
    "とても",
    "ちょっと",
    "すぐ",
    "きっと",
    "ぜひ",
    "たぶん",
    "もちろん",
    "やはり",
    "もし",
    "だから",
    "ところで",
    "つまり",
    "なお",
    "ただし",
    "さらに",
    "それで",
    "それに",
    "いい",
    "よい",
    "ほしい",
    "すごい",
    "うれしい",
    "かなしい",
    "たのしい",
    "おいしい",
    "かわいい",
    "きれい",
    "だめ",
    "いや",
    "あまり",
    "すこし",
    "たくさん",
    "みんな",
    "ほか",
];

/// Suffixes that make a failed run a person's name rather than a plain noun.
/// Only the kana ones can ever appear inside a hiragana run.
pub const HONORIFICS: &[&str] = &["ちゃん", "さん", "くん", "さま", "たん"];

// Fail-closed note, kept on purpose: the verb endings く/ぐ/す/つ/ぶ/む/る/て and a
// trailing-particle trim were both considered and rejected. Adding the endings
// to KEEP_KANA would let a kana name that decomposes into them — つる = つ+る,
// くに = く+に, てる = て+る — survive unmasked, and no context check can prove
// otherwise (a kana given name after a kanji surname, 佐藤つる, has exactly the
// shape of a kanji-stem verb). Trimming a particle-looking tail would leave part
// of a name whose own tail is a particle — ゆきの ends in の — visible. A run
// that fails the keep list is therefore masked whole, always: zero misses
// outranks keeping the predicate frame readable (行く's く is masked too).

/// Hiragana, or the prolonged sound mark that can sit inside a kana name.
fn is_hiragana(c: char) -> bool {
    ('\u{3041}'..='\u{3096}').contains(&c) || c == 'ー'
}

/// The keep-list spellings that can carry a predicate on their own: copula,
/// past, polite and volitional endings. A hiragana run built only from these
/// (`だった`, `ます`) is the sentence's frame; a run that needs anything
/// else from the keep list (`たろう` = た+ろ+う, where ろ is a sentence-final
/// particle, not an ending) is name-shaped. The split is what lets a kana
/// given name the tagger misparsed as a predicate be told apart from the
/// auxiliaries that really are the predicate (`山田だった` keeps だった).
pub const PREDICATE_KANA: &[&str] = &[
    "た",
    "だ",
    "だっ",
    "ます",
    "ませ",
    "まし",
    "ましょ",
    "ましょう",
    "ない",
    "ぬ",
    "う",
    "よう",
    "だろう",
    "でしょ",
    "でしょう",
    "なかっ",
    "なけれ",
];

/// Can `run` be spelled entirely with `words`?
///
/// Ambiguity does not matter for the decision: if **one** complete
/// decomposition exists, it counts. The DP is over character boundaries, so
/// a partial match never counts.
fn decomposes_with(run: &str, words: &[&str]) -> bool {
    let chars: Vec<char> = run.chars().collect();
    let mut reachable = vec![false; chars.len() + 1];
    reachable[0] = true;
    for start in 0..chars.len() {
        if !reachable[start] {
            continue;
        }
        for word in words {
            let len = word.chars().count();
            let end = start + len;
            if end > chars.len() || reachable[end] {
                continue;
            }
            if chars[start..end].iter().copied().eq(word.chars()) {
                reachable[end] = true;
            }
        }
    }
    reachable[chars.len()]
}

/// Can `run` be spelled entirely with [`KEEP_KANA`] entries?
pub fn is_kept(run: &str) -> bool {
    decomposes_with(run, KEEP_KANA)
}

/// A keep-list run that is not made of predicate endings alone.
///
/// This is the shape a kana given name has when the tagger misparses it as
/// the predicate and the kana gate therefore lets it through: `たろう`
/// decomposes into keep words, but not into endings only, so it is
/// name-shaped and a masked person span may absorb it. A pure ending run
/// (`だった`) is the frame and stays outside the span.
pub fn is_name_shaped(run: &str) -> bool {
    is_kept(run) && !decomposes_with(run, PREDICATE_KANA)
}

/// Every maximal hiragana run that cannot be explained by the keep list.
///
/// Each entry is `(start, end, label)`; the label is `人名` when the run ends
/// in a person's suffix and the fallback label otherwise. Callers drop the runs
/// that fall inside a mask token (a label may itself contain kana).
pub fn violations(text: &str) -> Vec<(usize, usize, String)> {
    let mut out: Vec<(usize, usize, String)> = Vec::new();
    let mut run_start: Option<usize> = None;
    for (index, ch) in text.char_indices() {
        if is_hiragana(ch) {
            run_start.get_or_insert(index);
        } else if let Some(start) = run_start.take() {
            push(&mut out, text, start, index);
        }
    }
    if let Some(start) = run_start {
        push(&mut out, text, start, text.len());
    }
    out
}

fn push(out: &mut Vec<(usize, usize, String)>, text: &str, start: usize, end: usize) {
    let run = &text[start..end];
    if is_kept(run) {
        return;
    }
    // A run carries the particles that follow the name, so `contains` rather
    // than `ends_with`: ののかちゃんが is still a person's name.
    let label = if HONORIFICS.iter().any(|suffix| run.contains(suffix)) {
        "人名"
    } else {
        crate::structure::FALLBACK
    };
    out.push((start, end, label.to_string()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grammar_decomposes_and_a_name_does_not() {
        // 来たのか = た + の + か: the sentence stays readable.
        assert!(is_kept("たのか"));
        assert!(is_kept("の"));
        assert!(is_kept("する"));
        assert!(is_kept("さん"));
        // The name does not: ちゃん is not a function word.
        assert!(!is_kept("ののかちゃん"));
        assert!(!is_kept("のかちゃん"));
        assert!(!is_kept("まあ"));
        // And the failure set is honest about its own shape: a name spelled
        // only in function words is indistinguishable from grammar.
        assert!(is_kept("ののか"));
    }

    #[test]
    fn a_violation_carries_a_label() {
        let name = violations("ののかちゃんが来た");
        assert_eq!(name.len(), 1);
        assert_eq!(name[0].2, "人名");
        let plain = violations("まあ、そう");
        assert!(plain.iter().any(|(_, _, label)| label == "その他名詞"));
    }

    #[test]
    fn a_kana_name_is_masked_whole_even_when_it_looks_like_grammar() {
        // Guarantee pin, fail-closed: the keep list deliberately does NOT hold
        // the verb endings く/ぐ/す/つ/ぶ/む/る/て, because a kana name that
        // decomposes into them (つる = つ+る, くに = く+に, てる = て+る) would
        // then pass unmasked. Every run that fails the keep list is masked
        // whole — including a name whose own tail is a particle (ゆきの ends
        // in の): no suffix is ever trimmed off a failed run.
        for name in ["つる", "つぐ", "くに", "てる", "ゆきの", "まさる"] {
            assert!(!is_kept(name), "{name} must not decompose into keep words");
            let text = format!("{name}。");
            let hits = violations(&text);
            assert_eq!(hits.len(), 1, "{name}");
            let (start, end, _) = &hits[0];
            assert_eq!(&text[*start..*end], name, "{name} must be masked whole");
        }
    }

    #[test]
    fn name_shaped_runs_are_told_apart_from_predicate_endings() {
        // A kana given name the tagger read as a predicate decomposes into
        // keep words but not into endings only (ろ is a final particle).
        assert!(is_name_shaped("たろう"));
        assert!(is_name_shaped("はな"));
        // The auxiliaries that really are the frame decompose into endings
        // alone and stay outside a name's span.
        assert!(!is_name_shaped("だった"));
        assert!(!is_name_shaped("ます"));
        assert!(!is_name_shaped("なかった"));
        // A run the keep list cannot explain at all is not name-shaped here;
        // the kana gate masks it whole instead.
        assert!(!is_name_shaped("はなこ"));
    }

    #[test]
    fn a_particle_after_a_name_is_masked_with_the_name() {
        // Guarantee pin, fail-closed: まあちゃんが is one run and is masked
        // whole — trimming が off it would be the D2 change, rejected because
        // a name can itself end in a particle. Over-masking the particle is
        // the accepted cost of zero misses.
        let hits = violations("まあちゃんが来た。");
        assert_eq!(hits.len(), 1);
        let (start, end, label) = &hits[0];
        assert_eq!(&"まあちゃんが来た。"[*start..*end], "まあちゃんが");
        assert_eq!(label, "人名");
    }
}
