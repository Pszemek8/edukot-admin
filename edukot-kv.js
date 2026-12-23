const SUPABASE_URL = process.env.SUPABASE_URL;
const BRIDGE_KEY = process.env.EDUKOT_SUPABASE_BRIDGE_KEY;

export async function redis(command) {
  if (!SUPABASE_URL || !BRIDGE_KEY) {
    throw new Error("Brakuje konfiguracji Supabase w Vercel.");
  }

  const response = await fetch(`${SUPABASE_URL.replace(/\/$/, "")}/functions/v1/edukot-kv`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-edukot-bridge-key": BRIDGE_KEY
    },
    body: JSON.stringify({ command })
  });

  const result = await response.json().catch(() => null);
  if (!response.ok || result?.error) {
    throw new Error("Błąd połączenia z bazą Supabase.");
  }
  return result;
}
