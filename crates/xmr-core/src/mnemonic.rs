//! Standard 25-word Monero Electrum English mnemonic encoding and constant-time word verification.
//!
//! Wordlist: The Monero Project standard 1,626-word English Electrum list (BSD-3-Clause).
//! Compatible with Monero CLI, Feather Wallet, and Cake Wallet when encoding the canonical
//! reduced 32-byte private spend key (`MoneroKeys::spend.to_bytes()`).

use zeroize::Zeroizing;

pub const WORD_COUNT: usize = 1626;
const PREFIX_LEN: usize = 3;

/// Standard IEEE 802.3 CRC-32 (matching Monero `boost::crc_32_type`).
fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// Encodes a 32-byte Monero private spend key into 25 word indices (zeroized on drop).
pub fn encode_indices(spend_bytes: &[u8; 32]) -> Zeroizing<[u16; 25]> {
    let n = WORD_COUNT as u64;
    let mut idx = Zeroizing::new([0u16; 25]);
    let mut pos = 0usize;
    for chunk in spend_bytes.chunks_exact(4) {
        let val = u64::from(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        let w1 = (val % n) as u16;
        let w2 = (((val / n) + u64::from(w1)) % n) as u16;
        let w3 = (((val / n / n) + u64::from(w2)) % n) as u16;
        idx[pos] = w1;
        idx[pos + 1] = w2;
        idx[pos + 2] = w3;
        pos += 3;
    }
    let mut prefixes = Zeroizing::new(Vec::with_capacity(24 * PREFIX_LEN));
    for &i in &idx[..24] {
        prefixes.extend_from_slice(&ENGLISH_WORDS[i as usize].as_bytes()[..PREFIX_LEN]);
    }
    let checksum_idx = (crc32_ieee(&prefixes) as usize) % 24;
    idx[24] = idx[checksum_idx];
    idx
}

/// Space-separated 25-word Monero Electrum mnemonic (zeroized on drop).
pub fn encode_mnemonic(spend_bytes: &[u8; 32]) -> Zeroizing<String> {
    let idx = encode_indices(spend_bytes);
    let mut s = Zeroizing::new(String::with_capacity(200));
    for (k, &i) in idx.iter().enumerate() {
        if k > 0 {
            s.push(' ');
        }
        s.push_str(ENGLISH_WORDS[i as usize]);
    }
    s
}

fn ct_eq_ascii_lower(expected: &str, actual: &str) -> bool {
    let e = expected.as_bytes();
    let a = actual.as_bytes();
    if e.len() != a.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&eb, &ab) in e.iter().zip(a.iter()) {
        diff |= eb ^ ab.to_ascii_lowercase();
    }
    diff == 0
}

/// Verifies 1-based word positions (`1..=25`) against the 25-word mnemonic of `spend_bytes`.
/// Requires at least 2 distinct valid positions and matching count of non-empty single-word answers.
/// Never returns the expected words.
pub fn verify_words(spend_bytes: &[u8; 32], positions: &[u32], answers: &[String]) -> bool {
    if positions.len() < 2 || positions.len() != answers.len() || positions.len() > 25 {
        return false;
    }
    // Require strictly distinct 1..=25 positions.
    let mut seen = [false; 25];
    for &pos in positions {
        if !(1..=25).contains(&pos) {
            return false;
        }
        let idx = (pos - 1) as usize;
        if seen[idx] {
            return false;
        }
        seen[idx] = true;
    }
    let word_indices = encode_indices(spend_bytes);
    let mut all_ok = true;
    for (&pos, ans) in positions.iter().zip(answers.iter()) {
        let trimmed = ans.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
            all_ok = false;
            continue;
        }
        let expected = ENGLISH_WORDS[word_indices[(pos - 1) as usize] as usize];
        all_ok &= ct_eq_ascii_lower(expected, trimmed);
    }
    all_ok
}

pub static ENGLISH_WORDS: [&str; WORD_COUNT] = [
    "abbey", "abducts", "ability", "ablaze", "abnormal", "abort", "abrasive", "absorb",
    "abyss", "academy", "aces", "aching", "acidic", "acoustic", "acquire", "across",
    "actress", "acumen", "adapt", "addicted", "adept", "adhesive", "adjust", "adopt",
    "adrenalin", "adult", "adventure", "aerial", "afar", "affair", "afield", "afloat",
    "afoot", "afraid", "after", "against", "agenda", "aggravate", "agile", "aglow",
    "agnostic", "agony", "agreed", "ahead", "aided", "ailments", "aimless", "airport",
    "aisle", "ajar", "akin", "alarms", "album", "alchemy", "alerts", "algebra",
    "alkaline", "alley", "almost", "aloof", "alpine", "already", "also", "altitude",
    "alumni", "always", "amaze", "ambush", "amended", "amidst", "ammo", "amnesty",
    "among", "amply", "amused", "anchor", "android", "anecdote", "angled", "ankle",
    "annoyed", "answers", "antics", "anvil", "anxiety", "anybody", "apart", "apex",
    "aphid", "aplomb", "apology", "apply", "apricot", "aptitude", "aquarium", "arbitrary",
    "archer", "ardent", "arena", "argue", "arises", "army", "around", "arrow",
    "arsenic", "artistic", "ascend", "ashtray", "aside", "asked", "asleep", "aspire",
    "assorted", "asylum", "athlete", "atlas", "atom", "atrium", "attire", "auburn",
    "auctions", "audio", "august", "aunt", "austere", "autumn", "avatar", "avidly",
    "avoid", "awakened", "awesome", "awful", "awkward", "awning", "awoken", "axes",
    "axis", "axle", "aztec", "azure", "baby", "bacon", "badge", "baffles",
    "bagpipe", "bailed", "bakery", "balding", "bamboo", "banjo", "baptism", "basin",
    "batch", "bawled", "bays", "because", "beer", "befit", "begun", "behind",
    "being", "below", "bemused", "benches", "berries", "bested", "betting", "bevel",
    "beware", "beyond", "bias", "bicycle", "bids", "bifocals", "biggest", "bikini",
    "bimonthly", "binocular", "biology", "biplane", "birth", "biscuit", "bite", "biweekly",
    "blender", "blip", "bluntly", "boat", "bobsled", "bodies", "bogeys", "boil",
    "boldly", "bomb", "border", "boss", "both", "bounced", "bovine", "bowling",
    "boxes", "boyfriend", "broken", "brunt", "bubble", "buckets", "budget", "buffet",
    "bugs", "building", "bulb", "bumper", "bunch", "business", "butter", "buying",
    "buzzer", "bygones", "byline", "bypass", "cabin", "cactus", "cadets", "cafe",
    "cage", "cajun", "cake", "calamity", "camp", "candy", "casket", "catch",
    "cause", "cavernous", "cease", "cedar", "ceiling", "cell", "cement", "cent",
    "certain", "chlorine", "chrome", "cider", "cigar", "cinema", "circle", "cistern",
    "citadel", "civilian", "claim", "click", "clue", "coal", "cobra", "cocoa",
    "code", "coexist", "coffee", "cogs", "cohesive", "coils", "colony", "comb",
    "cool", "copy", "corrode", "costume", "cottage", "cousin", "cowl", "criminal",
    "cube", "cucumber", "cuddled", "cuffs", "cuisine", "cunning", "cupcake", "custom",
    "cycling", "cylinder", "cynical", "dabbing", "dads", "daft", "dagger", "daily",
    "damp", "dangerous", "dapper", "darted", "dash", "dating", "dauntless", "dawn",
    "daytime", "dazed", "debut", "decay", "dedicated", "deepest", "deftly", "degrees",
    "dehydrate", "deity", "dejected", "delayed", "demonstrate", "dented", "deodorant", "depth",
    "desk", "devoid", "dewdrop", "dexterity", "dialect", "dice", "diet", "different",
    "digit", "dilute", "dime", "dinner", "diode", "diplomat", "directed", "distance",
    "ditch", "divers", "dizzy", "doctor", "dodge", "does", "dogs", "doing",
    "dolphin", "domestic", "donuts", "doorway", "dormant", "dosage", "dotted", "double",
    "dove", "down", "dozen", "dreams", "drinks", "drowning", "drunk", "drying",
    "dual", "dubbed", "duckling", "dude", "duets", "duke", "dullness", "dummy",
    "dunes", "duplex", "duration", "dusted", "duties", "dwarf", "dwelt", "dwindling",
    "dying", "dynamite", "dyslexic", "each", "eagle", "earth", "easy", "eating",
    "eavesdrop", "eccentric", "echo", "eclipse", "economics", "ecstatic", "eden", "edgy",
    "edited", "educated", "eels", "efficient", "eggs", "egotistic", "eight", "either",
    "eject", "elapse", "elbow", "eldest", "eleven", "elite", "elope", "else",
    "eluded", "emails", "ember", "emerge", "emit", "emotion", "empty", "emulate",
    "energy", "enforce", "enhanced", "enigma", "enjoy", "enlist", "enmity", "enough",
    "enraged", "ensign", "entrance", "envy", "epoxy", "equip", "erase", "erected",
    "erosion", "error", "eskimos", "espionage", "essential", "estate", "etched", "eternal",
    "ethics", "etiquette", "evaluate", "evenings", "evicted", "evolved", "examine", "excess",
    "exhale", "exit", "exotic", "exquisite", "extra", "exult", "fabrics", "factual",
    "fading", "fainted", "faked", "fall", "family", "fancy", "farming", "fatal",
    "faulty", "fawns", "faxed", "fazed", "feast", "february", "federal", "feel",
    "feline", "females", "fences", "ferry", "festival", "fetches", "fever", "fewest",
    "fiat", "fibula", "fictional", "fidget", "fierce", "fifteen", "fight", "films",
    "firm", "fishing", "fitting", "five", "fixate", "fizzle", "fleet", "flippant",
    "flying", "foamy", "focus", "foes", "foggy", "foiled", "folding", "fonts",
    "foolish", "fossil", "fountain", "fowls", "foxes", "foyer", "framed", "friendly",
    "frown", "fruit", "frying", "fudge", "fuel", "fugitive", "fully", "fuming",
    "fungal", "furnished", "fuselage", "future", "fuzzy", "gables", "gadget", "gags",
    "gained", "galaxy", "gambit", "gang", "gasp", "gather", "gauze", "gave",
    "gawk", "gaze", "gearbox", "gecko", "geek", "gels", "gemstone", "general",
    "geometry", "germs", "gesture", "getting", "geyser", "ghetto", "ghost", "giant",
    "giddy", "gifts", "gigantic", "gills", "gimmick", "ginger", "girth", "giving",
    "glass", "gleeful", "glide", "gnaw", "gnome", "goat", "goblet", "godfather",
    "goes", "goggles", "going", "goldfish", "gone", "goodbye", "gopher", "gorilla",
    "gossip", "gotten", "gourmet", "governing", "gown", "greater", "grunt", "guarded",
    "guest", "guide", "gulp", "gumball", "guru", "gusts", "gutter", "guys",
    "gymnast", "gypsy", "gyrate", "habitat", "hacksaw", "haggled", "hairy", "hamburger",
    "happens", "hashing", "hatchet", "haunted", "having", "hawk", "haystack", "hazard",
    "hectare", "hedgehog", "heels", "hefty", "height", "hemlock", "hence", "heron",
    "hesitate", "hexagon", "hickory", "hiding", "highway", "hijack", "hiker", "hills",
    "himself", "hinder", "hippo", "hire", "history", "hitched", "hive", "hoax",
    "hobby", "hockey", "hoisting", "hold", "honked", "hookup", "hope", "hornet",
    "hospital", "hotel", "hounded", "hover", "howls", "hubcaps", "huddle", "huge",
    "hull", "humid", "hunter", "hurried", "husband", "huts", "hybrid", "hydrogen",
    "hyper", "iceberg", "icing", "icon", "identity", "idiom", "idled", "idols",
    "igloo", "ignore", "iguana", "illness", "imagine", "imbalance", "imitate", "impel",
    "inactive", "inbound", "incur", "industrial", "inexact", "inflamed", "ingested", "initiate",
    "injury", "inkling", "inline", "inmate", "innocent", "inorganic", "input", "inquest",
    "inroads", "insult", "intended", "inundate", "invoke", "inwardly", "ionic", "irate",
    "iris", "irony", "irritate", "island", "isolated", "issued", "italics", "itches",
    "items", "itinerary", "itself", "ivory", "jabbed", "jackets", "jaded", "jagged",
    "jailed", "jamming", "january", "jargon", "jaunt", "javelin", "jaws", "jazz",
    "jeans", "jeers", "jellyfish", "jeopardy", "jerseys", "jester", "jetting", "jewels",
    "jigsaw", "jingle", "jittery", "jive", "jobs", "jockey", "jogger", "joining",
    "joking", "jolted", "jostle", "journal", "joyous", "jubilee", "judge", "juggled",
    "juicy", "jukebox", "july", "jump", "junk", "jury", "justice", "juvenile",
    "kangaroo", "karate", "keep", "kennel", "kept", "kernels", "kettle", "keyboard",
    "kickoff", "kidneys", "king", "kiosk", "kisses", "kitchens", "kiwi", "knapsack",
    "knee", "knife", "knowledge", "knuckle", "koala", "laboratory", "ladder", "lagoon",
    "lair", "lakes", "lamb", "language", "laptop", "large", "last", "later",
    "launching", "lava", "lawsuit", "layout", "lazy", "lectures", "ledge", "leech",
    "left", "legion", "leisure", "lemon", "lending", "leopard", "lesson", "lettuce",
    "lexicon", "liar", "library", "licks", "lids", "lied", "lifestyle", "light",
    "likewise", "lilac", "limits", "linen", "lion", "lipstick", "liquid", "listen",
    "lively", "loaded", "lobster", "locker", "lodge", "lofty", "logic", "loincloth",
    "long", "looking", "lopped", "lordship", "losing", "lottery", "loudly", "love",
    "lower", "loyal", "lucky", "luggage", "lukewarm", "lullaby", "lumber", "lunar",
    "lurk", "lush", "luxury", "lymph", "lynx", "lyrics", "macro", "madness",
    "magically", "mailed", "major", "makeup", "malady", "mammal", "maps", "masterful",
    "match", "maul", "maverick", "maximum", "mayor", "maze", "meant", "mechanic",
    "medicate", "meeting", "megabyte", "melting", "memoir", "menu", "merger", "mesh",
    "metro", "mews", "mice", "midst", "mighty", "mime", "mirror", "misery",
    "mittens", "mixture", "moat", "mobile", "mocked", "mohawk", "moisture", "molten",
    "moment", "money", "moon", "mops", "morsel", "mostly", "motherly", "mouth",
    "movement", "mowing", "much", "muddy", "muffin", "mugged", "mullet", "mumble",
    "mundane", "muppet", "mural", "musical", "muzzle", "myriad", "mystery", "myth",
    "nabbing", "nagged", "nail", "names", "nanny", "napkin", "narrate", "nasty",
    "natural", "nautical", "navy", "nearby", "necklace", "needed", "negative", "neither",
    "neon", "nephew", "nerves", "nestle", "network", "neutral", "never", "newt",
    "nexus", "nibs", "niche", "niece", "nifty", "nightly", "nimbly", "nineteen",
    "nirvana", "nitrogen", "nobody", "nocturnal", "nodes", "noises", "nomad", "noodles",
    "northern", "nostril", "noted", "nouns", "novelty", "nowhere", "nozzle", "nuance",
    "nucleus", "nudged", "nugget", "nuisance", "null", "number", "nuns", "nurse",
    "nutshell", "nylon", "oaks", "oars", "oasis", "oatmeal", "obedient", "object",
    "obliged", "obnoxious", "observant", "obtains", "obvious", "occur", "ocean", "october",
    "odds", "odometer", "offend", "often", "oilfield", "ointment", "okay", "older",
    "olive", "olympics", "omega", "omission", "omnibus", "onboard", "oncoming", "oneself",
    "ongoing", "onion", "online", "onslaught", "onto", "onward", "oozed", "opacity",
    "opened", "opposite", "optical", "opus", "orange", "orbit", "orchid", "orders",
    "organs", "origin", "ornament", "orphans", "oscar", "ostrich", "otherwise", "otter",
    "ouch", "ought", "ounce", "ourselves", "oust", "outbreak", "oval", "oven",
    "owed", "owls", "owner", "oxidant", "oxygen", "oyster", "ozone", "pact",
    "paddles", "pager", "pairing", "palace", "pamphlet", "pancakes", "paper", "paradise",
    "pastry", "patio", "pause", "pavements", "pawnshop", "payment", "peaches", "pebbles",
    "peculiar", "pedantic", "peeled", "pegs", "pelican", "pencil", "people", "pepper",
    "perfect", "pests", "petals", "phase", "pheasants", "phone", "phrases", "physics",
    "piano", "picked", "pierce", "pigment", "piloted", "pimple", "pinched", "pioneer",
    "pipeline", "pirate", "pistons", "pitched", "pivot", "pixels", "pizza", "playful",
    "pledge", "pliers", "plotting", "plus", "plywood", "poaching", "pockets", "podcast",
    "poetry", "point", "poker", "polar", "ponies", "pool", "popular", "portents",
    "possible", "potato", "pouch", "poverty", "powder", "pram", "present", "pride",
    "problems", "pruned", "prying", "psychic", "public", "puck", "puddle", "puffin",
    "pulp", "pumpkins", "punch", "puppy", "purged", "push", "putty", "puzzled",
    "pylons", "pyramid", "python", "queen", "quick", "quote", "rabbits", "racetrack",
    "radar", "rafts", "rage", "railway", "raking", "rally", "ramped", "randomly",
    "rapid", "rarest", "rash", "rated", "ravine", "rays", "razor", "react",
    "rebel", "recipe", "reduce", "reef", "refer", "regular", "reheat", "reinvest",
    "rejoices", "rekindle", "relic", "remedy", "renting", "reorder", "repent", "request",
    "reruns", "rest", "return", "reunion", "revamp", "rewind", "rhino", "rhythm",
    "ribbon", "richly", "ridges", "rift", "rigid", "rims", "ringing", "riots",
    "ripped", "rising", "ritual", "river", "roared", "robot", "rockets", "rodent",
    "rogue", "roles", "romance", "roomy", "roped", "roster", "rotate", "rounded",
    "rover", "rowboat", "royal", "ruby", "rudely", "ruffled", "rugged", "ruined",
    "ruling", "rumble", "runway", "rural", "rustled", "ruthless", "sabotage", "sack",
    "sadness", "safety", "saga", "sailor", "sake", "salads", "sample", "sanity",
    "sapling", "sarcasm", "sash", "satin", "saucepan", "saved", "sawmill", "saxophone",
    "sayings", "scamper", "scenic", "school", "science", "scoop", "scrub", "scuba",
    "seasons", "second", "sedan", "seeded", "segments", "seismic", "selfish", "semifinal",
    "sensible", "september", "sequence", "serving", "session", "setup", "seventh", "sewage",
    "shackles", "shelter", "shipped", "shocking", "shrugged", "shuffled", "shyness", "siblings",
    "sickness", "sidekick", "sieve", "sifting", "sighting", "silk", "simplest", "sincerely",
    "sipped", "siren", "situated", "sixteen", "sizes", "skater", "skew", "skirting",
    "skulls", "skydive", "slackens", "sleepless", "slid", "slower", "slug", "smash",
    "smelting", "smidgen", "smog", "smuggled", "snake", "sneeze", "sniff", "snout",
    "snug", "soapy", "sober", "soccer", "soda", "software", "soggy", "soil",
    "solved", "somewhere", "sonic", "soothe", "soprano", "sorry", "southern", "sovereign",
    "sowed", "soya", "space", "speedy", "sphere", "spiders", "splendid", "spout",
    "sprig", "spud", "spying", "square", "stacking", "stellar", "stick", "stockpile",
    "strained", "stunning", "stylishly", "subtly", "succeed", "suddenly", "suede", "suffice",
    "sugar", "suitcase", "sulking", "summon", "sunken", "superior", "surfer", "sushi",
    "suture", "swagger", "swept", "swiftly", "sword", "swung", "syllabus", "symptoms",
    "syndrome", "syringe", "system", "taboo", "tacit", "tadpoles", "tagged", "tail",
    "taken", "talent", "tamper", "tanks", "tapestry", "tarnished", "tasked", "tattoo",
    "taunts", "tavern", "tawny", "taxi", "teardrop", "technical", "tedious", "teeming",
    "tell", "template", "tender", "tepid", "tequila", "terminal", "testing", "tether",
    "textbook", "thaw", "theatrics", "thirsty", "thorn", "threaten", "thumbs", "thwart",
    "ticket", "tidy", "tiers", "tiger", "tilt", "timber", "tinted", "tipsy",
    "tirade", "tissue", "titans", "toaster", "tobacco", "today", "toenail", "toffee",
    "together", "toilet", "token", "tolerant", "tomorrow", "tonic", "toolbox", "topic",
    "torch", "tossed", "total", "touchy", "towel", "toxic", "toyed", "trash",
    "trendy", "tribal", "trolling", "truth", "trying", "tsunami", "tubes", "tucks",
    "tudor", "tuesday", "tufts", "tugs", "tuition", "tulips", "tumbling", "tunnel",
    "turnip", "tusks", "tutor", "tuxedo", "twang", "tweezers", "twice", "twofold",
    "tycoon", "typist", "tyrant", "ugly", "ulcers", "ultimate", "umbrella", "umpire",
    "unafraid", "unbending", "uncle", "under", "uneven", "unfit", "ungainly", "unhappy",
    "union", "unjustly", "unknown", "unlikely", "unmask", "unnoticed", "unopened", "unplugs",
    "unquoted", "unrest", "unsafe", "until", "unusual", "unveil", "unwind", "unzip",
    "upbeat", "upcoming", "update", "upgrade", "uphill", "upkeep", "upload", "upon",
    "upper", "upright", "upstairs", "uptight", "upwards", "urban", "urchins", "urgent",
    "usage", "useful", "usher", "using", "usual", "utensils", "utility", "utmost",
    "utopia", "uttered", "vacation", "vague", "vain", "value", "vampire", "vane",
    "vapidly", "vary", "vastness", "vats", "vaults", "vector", "veered", "vegan",
    "vehicle", "vein", "velvet", "venomous", "verification", "vessel", "veteran", "vexed",
    "vials", "vibrate", "victim", "video", "viewpoint", "vigilant", "viking", "village",
    "vinegar", "violin", "vipers", "virtual", "visited", "vitals", "vivid", "vixen",
    "vocal", "vogue", "voice", "volcano", "vortex", "voted", "voucher", "vowels",
    "voyage", "vulture", "wade", "waffle", "wagtail", "waist", "waking", "wallets",
    "wanted", "warped", "washing", "water", "waveform", "waxing", "wayside", "weavers",
    "website", "wedge", "weekday", "weird", "welders", "went", "wept", "were",
    "western", "wetsuit", "whale", "when", "whipped", "whole", "wickets", "width",
    "wield", "wife", "wiggle", "wildly", "winter", "wipeout", "wiring", "wise",
    "withdrawn", "wives", "wizard", "wobbly", "woes", "woken", "wolf", "womanly",
    "wonders", "woozy", "worry", "wounded", "woven", "wrap", "wrist", "wrong",
    "yacht", "yahoo", "yanks", "yard", "yawning", "yearbook", "yellow", "yesterday",
    "yeti", "yields", "yodel", "yoga", "younger", "yoyo", "zapped", "zeal",
    "zebra", "zero", "zesty", "zigzags", "zinger", "zippers", "zodiac", "zombie",
    "zones", "zoom",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_monero_official_functional_test_vector() {
        let spend: [u8; 32] = hex::decode("148d78d2aba7dbca5cd8f6abcfb0b3c009ffbdbea1ff373d50ed94d78286640e")
            .unwrap()
            .try_into()
            .unwrap();
        let got = encode_mnemonic(&spend);
        assert_eq!(
            got.as_str(),
            "velvet lymph giddy number token physics poetry unquoted nibs useful sabotage limits benches lifestyle eden nitrogen anvil fewest avoid batch vials washing fences goat unquoted"
        );
        assert!(verify_words(&spend, &[1, 25], &["velvet".into(), "unquoted".into()]));
        assert!(verify_words(&spend, &[2, 24], &["LYMPH".into(), "  goat  ".into()]));
        assert!(!verify_words(&spend, &[1, 25], &["velvet".into(), "wrong".into()]));
        assert!(!verify_words(&spend, &[1, 1], &["velvet".into(), "velvet".into()]));
        assert!(!verify_words(&spend, &[0, 2], &["velvet".into(), "lymph".into()]));
        assert!(!verify_words(&spend, &[1, 26], &["velvet".into(), "lymph".into()]));
        assert!(!verify_words(&spend, &[1], &["velvet".into()]));
    }
}
