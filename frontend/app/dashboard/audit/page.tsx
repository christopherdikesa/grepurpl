import { redirect } from "next/navigation";

export default async function Audit({ searchParams }: { searchParams: Promise<{ id?: string }> }) {
  const { id } = await searchParams;
  redirect(id ? `/dashboard?v=audit&id=${encodeURIComponent(id)}` : "/dashboard?v=audits");
}
