import hermesIconUrl from "../../assets/hermes-icon.png";

export function HermesIcon({
  size = 16,
  className = "",
}: {
  size?: number;
  className?: string;
}) {
  return (
    <img
      src={hermesIconUrl}
      width={size}
      height={size}
      alt="Hermes Agent"
      className={`shrink-0 rounded-[4px] object-cover ring-1 ring-white/10 ${className}`}
    />
  );
}

export function BrandWordmark({
  brand,
  className = "",
}: {
  brand: "intel" | "samsung" | "micron" | "kingston" | "kioxia" | "dell";
  className?: string;
}) {
  switch (brand) {
    case "intel":
      return (
        <span
          className={`inline-flex items-center font-sans text-[10px] font-bold tracking-[0.04em] text-[#60a5fa] ${className}`}
        >
          intel<span className="ml-[1px] h-[3px] w-[3px] self-start rounded-full bg-[#38bdf8]" />
        </span>
      );
    case "samsung":
      return (
        <span
          className={`inline-flex items-center rounded-full bg-[#1428a0]/85 px-1.5 py-[1px] font-sans text-[8.5px] font-bold tracking-[0.12em] text-white ${className}`}
        >
          SAMSUNG
        </span>
      );
    case "micron":
      return (
        <span
          className={`inline-flex items-center font-sans text-[10px] font-semibold tracking-[-0.02em] text-zinc-200 italic ${className}`}
        >
          <span className="mr-0.5 inline-block h-2 w-2 rounded-full border border-sky-400/80" />
          Micron
        </span>
      );
    case "kingston":
      return (
        <span
          className={`inline-flex items-center font-sans text-[10px] font-bold tracking-[-0.01em] text-[#f87171] ${className}`}
        >
          Kingston
        </span>
      );
    case "kioxia":
      return (
        <span
          className={`inline-flex items-center font-sans text-[9.5px] font-semibold tracking-[0.14em] text-zinc-200 ${className}`}
        >
          KIOXIA
        </span>
      );
    case "dell":
      return (
        <span
          className={`inline-flex items-center font-sans text-[10px] font-bold tracking-[0.08em] text-[#60a5fa] ${className}`}
        >
          DELL
        </span>
      );
  }
}
