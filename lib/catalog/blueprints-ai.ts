import rawRows from "../../data/templates/ai-security-blueprints.json";
import type { Blueprint } from "@/lib/catalog/blueprints";

/** Additional AI Security templates stored as Blueprint records with lookup codes. */
export const AI_SECURITY_BLUEPRINTS = rawRows as Blueprint[];

export const EXPECTED_AI_SECURITY_TEMPLATE_COUNT = 29;
