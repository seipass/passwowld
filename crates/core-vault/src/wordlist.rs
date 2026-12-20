//! Embedded clean English wordlist (1064 distinct lowercase ASCII words, ~10.05 bits/word).
//! Used by [`crate::generator::generate_passphrase`] with zero runtime I/O (wasm32-safe).

pub const WORDLIST: &[&str] = &[
    // A (48)
    "able", "about", "above", "absent", "acorn", "acre", "across", "act", "actor", "adapt", "added",
    "adjust", "admit", "adopt", "adult", "after", "again", "agent", "agree", "ahead", "aim", "air",
    "aisle", "alarm", "album", "alert", "alike", "alive", "allow", "alloy", "almond", "alone",
    "along", "aloud", "alpha", "alpine", "also", "alter", "amber", "amend", "among", "ample",
    "anchor", "angel", "angle", "ankle", "answer", "anvil", // B (64)
    "badge", "bagel", "baker", "bamboo", "banana", "bandit", "banner", "banjo", "barber", "barley",
    "barn", "barrel", "basal", "basin", "basket", "batch", "beach", "beacon", "beagle", "beak",
    "beam", "bean", "beard", "beast", "beaver", "become", "beech", "beetle", "before", "begin",
    "behave", "behind", "belfry", "belief", "bell", "below", "bench", "berry", "beyond", "bicycle",
    "billow", "birch", "bird", "bison", "bitter", "black", "blade", "blank", "blaze", "bleak",
    "blend", "bless", "blink", "bliss", "block", "bloom", "blossom", "blue", "bluff", "blunt",
    "blush", "board", "boat", "bobcat", // C (72)
    "cabin", "cable", "cactus", "cadet", "cafe", "cage", "cake", "calm", "camel", "camera", "camp",
    "canal", "canary", "candle", "candy", "canyon", "cape", "carbon", "card", "cargo", "carpet",
    "carrot", "cart", "carve", "castle", "casual", "catch", "cattle", "cause", "cavern", "cedar",
    "celery", "cellar", "cement", "center", "cereal", "chain", "chair", "chalk", "chance",
    "change", "chapel", "charge", "charm", "chart", "chase", "cheek", "cheese", "cherry", "chess",
    "chest", "chick", "chief", "chime", "chimp", "choice", "choose", "chord", "chorus", "chosen",
    "cider", "cigar", "cinder", "cinema", "circle", "circus", "citrus", "city", "civic", "claim",
    "clamp", "clasp", // D (56)
    "dagger", "daily", "dairy", "daisy", "dance", "daring", "dark", "dash", "data", "date", "dawn",
    "day", "deal", "dear", "debate", "decade", "deck", "decode", "decoy", "deed", "deep", "deer",
    "defend", "define", "degree", "delay", "delta", "deluxe", "demand", "denim", "dense", "dental",
    "depart", "depend", "depot", "depth", "desert", "design", "desk", "detail", "detect", "device",
    "devote", "dial", "diary", "dice", "diesel", "differ", "digest", "digit", "dime", "dimple",
    "diner", "dinner", "direct", "dirty", // E (40)
    "eagle", "early", "earth", "easel", "easily", "east", "easy", "echo", "edible", "edit",
    "editor", "effort", "egg", "eight", "either", "elbow", "elder", "elect", "eleven", "elm",
    "embark", "ember", "emblem", "embody", "emerge", "empire", "employ", "empty", "enable",
    "enact", "encore", "end", "ending", "endure", "energy", "engage", "engine", "enjoy", "enlist",
    "enough", // F (56)
    "fable", "fabric", "facade", "face", "fact", "factor", "fade", "fair", "fairy", "faith",
    "falcon", "fall", "fame", "family", "famous", "fancy", "fang", "farm", "farmer", "fast",
    "father", "faucet", "fault", "favor", "feast", "feat", "feather", "feed", "feel", "feline",
    "fellow", "felt", "fence", "fender", "ferry", "fertile", "fetch", "fever", "fiber", "fiction",
    "field", "fierce", "fifteen", "fifth", "fifty", "fig", "figure", "file", "film", "filter",
    "final", "finch", "find", "fine", "finger", "finish", // G (48)
    "gadget", "gain", "gala", "galaxy", "gale", "gallon", "gallop", "game", "gamma", "gap",
    "garage", "garden", "garlic", "garnet", "gate", "gather", "gauge", "gazelle", "gear", "gecko",
    "gem", "gender", "genius", "genre", "gentle", "geyser", "ghost", "giant", "gift", "gig",
    "ginger", "giraffe", "give", "glad", "glance", "glare", "glass", "gleam", "glide", "glimmer",
    "glint", "globe", "gloom", "glory", "gloss", "glove", "glow", "glue", // H (48)
    "habit", "hail", "hair", "half", "hall", "halo", "halt", "hammer", "hamper", "hand", "handle",
    "handy", "hang", "happen", "happy", "harbor", "hard", "hardy", "harm", "harp", "haste",
    "hatch", "haven", "hawk", "hay", "hazard", "hazel", "head", "health", "heap", "heart",
    "hearth", "heat", "heavy", "hedge", "height", "helium", "hello", "helmet", "help", "helper",
    "hemp", "hen", "herb", "herd", "hero", "heroic", "heron", // I (32)
    "ice", "icicle", "icon", "idea", "ideal", "idle", "idol", "igloo", "ignite", "ignore", "image",
    "impose", "inch", "income", "index", "indigo", "indoor", "infant", "info", "ink", "inlet",
    "inner", "input", "insect", "inside", "insist", "intact", "intake", "intro", "invent",
    "invest", "invite", // J (24)
    "jacket", "jade", "jaguar", "jam", "jar", "jasper", "jaw", "jazz", "jeans", "jelly", "jester",
    "jet", "jewel", "jigsaw", "jingle", "job", "jog", "join", "joint", "joke", "jolly", "jolt",
    "joy", "judge", // K (24)
    "kayak", "keen", "keep", "keeper", "kelp", "kennel", "kernel", "kettle", "key", "khaki",
    "kick", "kid", "kind", "kindle", "king", "kiosk", "kit", "kite", "kitten", "kiwi", "kneel",
    "knife", "knight", "knot", // L (48)
    "label", "labor", "lace", "ladder", "ladle", "lady", "lagoon", "lair", "lake", "lamb", "lamp",
    "lance", "land", "lane", "lantern", "lap", "lapel", "larch", "large", "lark", "laser", "lasso",
    "last", "latch", "late", "later", "lathe", "laugh", "launch", "laurel", "lava", "lawn",
    "layer", "lazy", "lead", "leader", "leaf", "league", "lean", "leap", "learn", "lease", "leash",
    "least", "ledge", "leech", "left", "legacy", // M (56)
    "magnet", "magpie", "mail", "main", "major", "make", "maker", "mallet", "mammal", "mango",
    "manor", "mantle", "manual", "maple", "marble", "march", "margin", "marine", "mark", "market",
    "marsh", "martin", "mask", "mason", "mast", "master", "mat", "match", "mate", "math", "matrix",
    "matter", "meadow", "meal", "mean", "meat", "medal", "media", "medley", "mellow", "melody",
    "melon", "melt", "member", "memo", "memory", "mend", "menu", "mercy", "merge", "merit",
    "merry", "mesh", "metal", "meteor", "meter", // N (32)
    "nachos", "name", "narrow", "nation", "native", "nature", "naval", "navy", "near", "neat",
    "nectar", "need", "needle", "neon", "nephew", "nerve", "nest", "net", "neural", "never", "new",
    "newly", "news", "next", "nib", "nice", "nickel", "niece", "night", "nimble", "nine", "noble",
    // O (32)
    "oak", "oar", "oasis", "oat", "oatmeal", "object", "obtain", "ocean", "ochre", "octave", "odd",
    "offer", "office", "often", "oil", "okapi", "old", "olive", "omega", "omen", "onion", "online",
    "only", "onset", "onyx", "opal", "open", "opera", "optics", "option", "oracle", "orange",
    // P (64)
    "pace", "pack", "packet", "pact", "paddle", "page", "paint", "pair", "palace", "pale", "palm",
    "panda", "panel", "panic", "panther", "pantry", "paper", "parade", "parcel", "parent", "park",
    "parrot", "part", "party", "pass", "pasta", "paste", "patch", "path", "patio", "patrol",
    "pause", "pave", "paw", "peace", "peach", "peak", "pear", "pearl", "pebble", "pecan", "pedal",
    "peel", "peer", "pelican", "pen", "pencil", "penny", "peony", "people", "pepper", "perch",
    "permit", "person", "petal", "petrol", "pewter", "phase", "phone", "photo", "piano", "pick",
    "picnic", "piece", // Q (16)
    "quail", "quake", "qualm", "quark", "quart", "quartz", "queen", "quest", "queue", "quick",
    "quiet", "quill", "quilt", "quince", "quirk", "quota", // R (56)
    "rabbit", "race", "radar", "radio", "radish", "raft", "rail", "rain", "raise", "raisin",
    "rake", "rally", "ram", "ramp", "ranch", "range", "rapid", "rare", "rascal", "rate", "ratio",
    "raven", "ray", "razor", "reach", "react", "read", "ready", "real", "realm", "reap", "reason",
    "rebel", "recall", "recipe", "record", "red", "reed", "reef", "reel", "refer", "refine",
    "refit", "reflex", "reform", "refuge", "regain", "region", "regret", "reign", "rejoin",
    "relay", "relic", "relief", "rely", "remedy", // S (72)
    "saddle", "safari", "safe", "safety", "sage", "sail", "sailor", "saint", "salad", "salary",
    "salmon", "salon", "salt", "salute", "same", "sample", "sand", "sandal", "sandy", "sane",
    "sap", "satin", "sauce", "saucer", "sauna", "save", "saving", "savor", "scale", "scan",
    "scarf", "scene", "scent", "scheme", "school", "science", "scoop", "scope", "score", "scout",
    "scrap", "screen", "script", "scroll", "scrub", "sea", "seal", "seam", "search", "season",
    "seat", "second", "secret", "sector", "seed", "seek", "seem", "select", "self", "seller",
    "send", "sense", "sensor", "sentry", "sepia", "sequel", "serene", "series", "serum", "serve",
    "server", "settle", // T (56)
    "table", "tablet", "tackle", "taco", "tact", "tag", "tail", "tailor", "take", "tale", "talent",
    "talk", "tall", "tame", "tan", "tango", "tank", "tap", "tape", "target", "task", "taste",
    "tasty", "tawny", "taxi", "tea", "teach", "teal", "team", "teapot", "tear", "tech", "teddy",
    "tell", "tempo", "ten", "tend", "tender", "tennis", "tenor", "tent", "term", "terra", "test",
    "text", "thank", "thaw", "theme", "then", "theory", "there", "thick", "thief", "thimble",
    "thin", "thing", // U (24)
    "udder", "ultra", "umber", "umpire", "unable", "unbolt", "uncle", "under", "undid", "undo",
    "unfair", "unfold", "unify", "union", "unique", "unit", "unite", "unity", "unlock", "unseen",
    "untidy", "until", "unwind", "upbeat", // V (24)
    "vacant", "vale", "valid", "valley", "valor", "value", "valve", "van", "vanilla", "vanish",
    "vapor", "vary", "vase", "vast", "vault", "vector", "veil", "vein", "velvet", "vendor",
    "venture", "verb", "verge", "verify", // W (40)
    "wade", "wafer", "waffle", "wagon", "waist", "wait", "wake", "walk", "wall", "wallet",
    "walnut", "walrus", "wand", "want", "warm", "warmth", "warn", "warp", "wash", "wasp", "watch",
    "water", "wave", "wax", "way", "wealth", "wear", "weave", "web", "wedge", "weed", "week",
    "weight", "weld", "well", "west", "whale", "wheat", "wheel", "while",
    // X, Y, Z (32)
    "xenon", "xerox", "yacht", "yak", "yam", "yard", "yarn", "yaw", "yawn", "year", "yeast", "yell",
    "yellow", "yelp", "yes", "yield", "yoga", "yoke", "yolk", "young", "youth", "zebra", "zenith",
    "zephyr", "zero", "zest", "zigzag", "zinc", "zip", "zipper", "zone", "zoom",
];
