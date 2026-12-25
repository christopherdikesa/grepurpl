import PageShell from "../PageShell";
import "../../landing/style.css";
import "../../landing/sections.css";
import { Pricing } from "../../landing/sections";

export default function PricingPage() {
  return <PageShell><div className="lpage wide"><Pricing /></div></PageShell>;
}
