// FIXTURE LIMPA: no cliente só a anon key (pública por design) via ambiente.
// A service_role vive só no servidor, fora deste bundle.
import { createClient } from "@supabase/supabase-js";

export const supabase = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL,
  process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY,
);

// Chave publishable (pk_) é pública por design — quem protege o dado é o RLS.
export const STRIPE_PUBLISHABLE_KEY = "pk_FAKE_publishable_anon_key_000";
