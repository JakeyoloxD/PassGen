#!/usr/bin/env python3
"""
passgen.py — Default password generator for new user accounts.

Passwords are safe for SQL, HTML, URLs, and shells:
  - No single/double quotes, semicolons, hashes, ampersands, pipes, backticks
  - Format: CapWord + CapWord + Symbol + 3-digit number
  - Example: BlueFarm!742, DarkMint@391, StonePeak-608

Usage:
  python passgen.py                        # generate 1 random password
  python passgen.py "John Doe"             # normalize input, then generate
  python passgen.py -n 5                   # generate 5 passwords
  python passgen.py -n 3 -w 3             # 3-word passwords, 3 of them
  echo "alice@corp.com" | python passgen.py  # pipe input
"""

import secrets
import re
import sys
import argparse

# Safe everywhere: SQL, HTML, URLs, shells, most password validators
SAFE_SYMBOLS = "!@$-_"

# Curated wordlist: short (4-6 chars), clear, no ambiguous letter combos
WORDLIST = [
    "acid", "acre", "aged", "aide", "arch", "area", "army", "atom",
    "bait", "band", "bark", "barn", "base", "bath", "bead", "beam",
    "bear", "bell", "belt", "bird", "bite", "blob", "blow", "blue",
    "bold", "bolt", "bond", "bone", "book", "boom", "boot", "bore",
    "boss", "bulk", "bull", "burn", "burp", "cage", "cake", "calm",
    "cane", "card", "care", "cart", "cave", "cell", "chip", "clam",
    "claw", "clay", "clip", "club", "coat", "code", "coil", "coin",
    "cold", "colt", "cone", "cope", "cord", "core", "corn", "coup",
    "crab", "crew", "crop", "crow", "cube", "cure", "curl", "damp",
    "dare", "dark", "dart", "data", "dawn", "deal", "deep", "deer",
    "desk", "dial", "dice", "diet", "disk", "dive", "dock", "dome",
    "dose", "dove", "draw", "drop", "drum", "dune", "dusk", "dust",
    "duty", "echo", "edge", "epic", "exam", "exit", "face", "fact",
    "fair", "fall", "fame", "farm", "fast", "fear", "feed", "feel",
    "file", "fill", "film", "find", "fire", "firm", "fish", "fist",
    "flag", "flat", "flip", "flow", "foam", "fold", "folk", "fond",
    "font", "food", "ford", "fork", "form", "fort", "free", "fuel",
    "full", "fund", "fuse", "gain", "game", "gaze", "gear", "gift",
    "gist", "glad", "glow", "glue", "goal", "gold", "golf", "gown",
    "grab", "gray", "grid", "grin", "grip", "grow", "gulf", "gust",
    "hack", "hail", "half", "hall", "hand", "hard", "harm", "harp",
    "haul", "hawk", "heal", "heap", "heat", "heel", "helm", "herb",
    "hero", "high", "hill", "hint", "hire", "hold", "hole", "holy",
    "home", "hood", "hook", "hope", "horn", "hose", "host", "hull",
    "hunt", "idle", "iron", "isle", "item", "jade", "jazz", "jest",
    "join", "joke", "jolt", "jump", "jury", "just", "keen", "kind",
    "king", "kite", "knee", "knob", "knot", "lace", "lake", "lamp",
    "land", "lane", "lava", "lawn", "lead", "leaf", "lean", "leap",
    "lend", "lens", "lift", "lily", "lime", "line", "link", "lion",
    "list", "load", "lock", "loft", "loop", "lore", "luck", "lure",
    "lush", "malt", "mark", "mask", "mass", "mast", "mate", "maze",
    "meal", "melt", "mesh", "mild", "milk", "mill", "mind", "mine",
    "mint", "mist", "mode", "mole", "monk", "moon", "moth", "muse",
    "musk", "nail", "navy", "near", "neck", "nest", "next", "nice",
    "node", "norm", "note", "nova", "oath", "odds", "once", "open",
    "opus", "pack", "paid", "pain", "pair", "pale", "palm", "park",
    "part", "pass", "path", "peak", "pear", "peel", "peer", "pick",
    "pier", "pile", "pill", "pine", "pipe", "plan", "play", "plot",
    "plow", "poem", "poet", "poll", "polo", "pool", "port", "pose",
    "post", "pour", "prey", "prod", "pull", "pump", "pure", "push",
    "rack", "raid", "rail", "rain", "ramp", "rank", "rate", "read",
    "real", "reel", "rent", "rest", "rice", "rich", "ride", "ring",
    "riot", "rise", "risk", "road", "roam", "rock", "role", "roll",
    "roof", "room", "root", "rope", "rose", "ruin", "rule", "rune",
    "rush", "rust", "safe", "sage", "sail", "salt", "sand", "sane",
    "save", "seal", "seam", "seed", "seek", "self", "sell", "send",
    "shed", "ship", "shoe", "shop", "show", "shut", "silk", "sing",
    "sink", "site", "size", "skip", "slab", "slam", "slim", "slip",
    "slow", "snap", "snow", "soak", "soap", "soar", "sock", "soft",
    "soil", "sole", "song", "soon", "sore", "soul", "soup", "spin",
    "spot", "spur", "star", "stay", "stem", "step", "stew", "stir",
    "stop", "stun", "suit", "surf", "swim", "tail", "tale", "tall",
    "tame", "tank", "tape", "task", "team", "tear", "tech", "tend",
    "term", "test", "text", "tide", "tile", "time", "tint", "tire",
    "toad", "toll", "tomb", "tone", "tool", "tour", "town", "tray",
    "tree", "trek", "trim", "trio", "trip", "trot", "tube", "tuck",
    "tuna", "tune", "turf", "turn", "tusk", "twin", "type", "urge",
    "vale", "vane", "vary", "vast", "veil", "vein", "vent", "vest",
    "vibe", "view", "vine", "void", "volt", "vote", "wade", "wake",
    "walk", "wall", "wand", "ward", "warm", "warp", "wary", "wave",
    "weak", "weld", "well", "west", "wide", "wild", "wind", "wing",
    "wire", "wise", "wish", "woke", "wolf", "wood", "work", "worn",
    "wrap", "wren", "yard", "yell", "zero", "zinc", "zone", "zoom",
]

WORDLIST = sorted(set(WORDLIST))


def normalize(text: str) -> str:
    """Lowercase, strip whitespace and non-alphanumeric characters."""
    text = text.strip().lower()
    text = re.sub(r"\s+", "", text)
    text = re.sub(r"[^a-z0-9]", "", text)
    return text


def generate_password(num_words: int = 2) -> str:
    """Generate one cryptographically random default password."""
    words = [secrets.choice(WORDLIST).capitalize() for _ in range(num_words)]
    number = str(secrets.randbelow(900) + 100)   # 100–999
    symbol = secrets.choice(SAFE_SYMBOLS)
    return "".join(words) + symbol + number


def main():
    parser = argparse.ArgumentParser(
        description="Generate safe default passwords for new user accounts.",
        epilog=(
            "Safe symbols used: !  @  $  -  _\n"
            "Excluded: # ' \" ; & | ` \\ < > ( ) — nothing that bites SQL/HTML/shell."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "input",
        nargs="?",
        help="Optional plaintext to normalize and display (e.g. username, full name).",
    )
    parser.add_argument(
        "-n", "--count",
        type=int,
        default=1,
        metavar="N",
        help="How many passwords to generate (default: 1).",
    )
    parser.add_argument(
        "-w", "--words",
        type=int,
        default=2,
        choices=[2, 3],
        metavar="W",
        help="Words per password — 2 or 3 (default: 2).",
    )
    args = parser.parse_args()

    # Accept input from positional arg or piped stdin
    raw_input = args.input
    if raw_input is None and not sys.stdin.isatty():
        raw_input = sys.stdin.read()

    if raw_input:
        norm = normalize(raw_input)
        print(f"  Input     : {raw_input.strip()!r}")
        print(f"  Normalized: {norm!r}")
        print()

    label = "Password" if args.count == 1 else "Passwords"
    print(f"Generated {args.count} {label}:")
    for _ in range(args.count):
        print(f"  {generate_password(num_words=args.words)}")


if __name__ == "__main__":
    main()
