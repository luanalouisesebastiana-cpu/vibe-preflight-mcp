// FIXTURE VULNERÁVEL — todos os valores são FALSOS, só para teste do scanner.
import { createClient } from "@supabase/supabase-js";

// ERRO: service_role (bypassa todo o RLS) embutida no código do cliente
export const supabaseAdmin = createClient(
  "https://fake-project.supabase.co",
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.FAKE_SERVICE_ROLE_PAYLOAD.FAKE_SIGNATURE",
);

export const SUPABASE_SERVICE_ROLE_KEY = "service_role_FAKE_test_key_123";

// ERRO: chave secreta do Stripe no frontend
const STRIPE_SECRET = "sk_live_FAKE_test_123";

export { STRIPE_SECRET };
