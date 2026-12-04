import type { PublicKeyRecord } from "./types";

const ADJECTIVES = [
  "Melodic", "Harmonic", "Acoustic", "Electric", "Mellow", "Groovy", "Funky", "Vibrant",
  "Golden", "Crystal", "Velvet", "Cosmic", "Stellar", "Radiant", "Mystic", "Serene",
  "Dynamic", "Smooth", "Crisp", "Warm", "Bright", "Deep", "Swift", "Bold",
  "Noble", "Grand", "Royal", "Epic", "Vivid", "Lucid", "Prime", "Pure",
  "Sonic", "Hyper", "Ultra", "Mega", "Super", "Astral", "Lunar", "Solar",
  "Neon", "Retro", "Classic", "Modern", "Fusion", "Primal", "Zen", "Nova",
  "Alpha", "Omega", "Delta", "Sigma", "Quantum", "Atomic", "Cyber", "Digital",
  "Analog", "Stereo", "Studio", "Live", "Remix", "Master", "Platinum", "Diamond"
];

const NOUNS = [
  "Bass", "Guitar", "Piano", "Drum", "Synth", "Chord", "Beat", "Riff",
  "Note", "Tempo", "Rhythm", "Melody", "Verse", "Chorus", "Bridge", "Hook",
  "Track", "Vinyl", "Record", "Album", "Mix", "Tape", "Loop", "Sample",
  "Treble", "Octave", "Scale", "Arpeggio", "Cadence", "Motif", "Theme", "Score",
  "Cymbal", "Snare", "Kick", "Hihat", "Conga", "Bongo", "Shaker", "Gong",
  "Violin", "Cello", "Flute", "Horn", "Trumpet", "Sax", "Harp", "Bell",
  "Staccato", "Legato", "Crescendo", "Fermata", "Vibrato", "Tremolo", "Glissando", "Sforzando",
  "Forte", "Allegro", "Adagio", "Presto", "Andante", "Largo", "Vivace", "Maestro"
];

const ACTIONS = [
  "Solo", "Remix", "Groove", "Flow", "Vibe", "Echo", "Pulse", "Drift",
  "Wave", "Loop", "Drop", "Rise", "Fade", "Blend", "Sync", "Glide",
  "Swing", "Bounce", "Slide", "Roll", "Spin", "Twist", "Shake", "Break",
  "Jam", "Play", "Rock", "Pop", "Jazz", "Funk", "Soul", "Blues",
  "Surge", "Rush", "Dash", "Zoom", "Flash", "Spark", "Blast", "Burst",
  "Chill", "Cruise", "Coast", "Sway", "Float", "Hover", "Soar", "Leap",
  "Strike", "Stomp", "Clap", "Snap", "Tap", "Slap", "Pluck", "Strum",
  "Hum", "Sing", "Chant", "Call", "Shout", "Whisper", "Croon", "Belt"
];

export async function getPublicKey(
  db: D1Database,
  keyId: string
): Promise<PublicKeyRecord | null> {
  return await db
    .prepare("SELECT * FROM public_keys WHERE key_id = ?")
    .bind(keyId.toLowerCase())
    .first<PublicKeyRecord>();
}

export async function registerPublicKey(
  db: D1Database,
  keyId: string,
  publicKeyJwk: JsonWebKey
): Promise<PublicKeyRecord> {
  const normalizedKeyId = keyId.toLowerCase();
  const displayName = generateDisplayName(normalizedKeyId);
  const publicKeyJson = JSON.stringify(publicKeyJwk);

  await db
    .prepare(
      "INSERT INTO public_keys (key_id, public_key, display_name) VALUES (?, ?, ?)"
    )
    .bind(normalizedKeyId, publicKeyJson, displayName)
    .run();

  return {
    key_id: normalizedKeyId,
    public_key: publicKeyJson,
    display_name: displayName,
    created_at: new Date().toISOString()
  };
}

export function generateDisplayName(keyId: string): string {
  const hex = keyId.toLowerCase().replace(/[^0-9a-f]/g, "");
  const adjIndex = parseInt(hex.slice(0, 2), 16) % ADJECTIVES.length;
  const nounIndex = parseInt(hex.slice(2, 4), 16) % NOUNS.length;
  const actionIndex = parseInt(hex.slice(4, 6), 16) % ACTIONS.length;

  return `${ADJECTIVES[adjIndex]}${NOUNS[nounIndex]}${ACTIONS[actionIndex]}`;
}

// A public_keys row for an identity first seen through identity v2. Its key is checked through
// device certificates, so there is no P-256 key to store. This value never verifies a v1
// signature, and a v1 request with the matching P-256 key can claim the row (claimV2Identity).
export const V2_ONLY_PUBLIC_KEY = '{"v2Only":true}';

export function isV2OnlyRecord(record: PublicKeyRecord): boolean {
  return record.public_key === V2_ONLY_PUBLIC_KEY;
}

export function ensureV2Identity(db: D1Database, keyId: string): D1PreparedStatement {
  const normalizedKeyId = keyId.toLowerCase();
  return db
    .prepare(
      "INSERT OR IGNORE INTO public_keys (key_id, public_key, display_name) VALUES (?, ?, ?)"
    )
    .bind(normalizedKeyId, V2_ONLY_PUBLIC_KEY, generateDisplayName(normalizedKeyId));
}

export async function claimV2Identity(
  db: D1Database,
  record: PublicKeyRecord,
  publicKeyJwk: JsonWebKey
): Promise<PublicKeyRecord> {
  const publicKeyJson = JSON.stringify(publicKeyJwk);
  await db
    .prepare("UPDATE public_keys SET public_key = ? WHERE key_id = ? AND public_key = ?")
    .bind(publicKeyJson, record.key_id, V2_ONLY_PUBLIC_KEY)
    .run();
  return { ...record, public_key: publicKeyJson };
}
