// FIXTURE LIMPA: premium é decidido no servidor/banco, nunca no navegador.
import { supabase } from "./client.js";

export async function isPremium(userId) {
  const { data } = await supabase
    .from("subscriptions")
    .select("status")
    .eq("user_id", userId)
    .single();
  return data?.status === "active";
}
