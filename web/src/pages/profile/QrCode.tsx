import { useMemo } from "react";
import qrcode from "qrcode-generator";

/** QR code rendered client-side as one SVG path (no data leaves the browser). */
export function QrCode({ value, size = 184, label }: { value: string; size?: number; label: string }) {
  const { d, n } = useMemo(() => {
    const qr = qrcode(0, "M");
    qr.addData(value);
    qr.make();
    const count = qr.getModuleCount();
    let path = "";
    for (let r = 0; r < count; r++) for (let c = 0; c < count; c++) if (qr.isDark(r, c)) path += `M${c + 4} ${r + 4}h1v1h-1z`;
    return { d: path, n: count + 8 };
  }, [value]);
  return (
    <svg width={size} height={size} viewBox={`0 0 ${n} ${n}`} role="img" aria-label={label} shapeRendering="crispEdges" style={{ background: "#fff", borderRadius: 8, display: "block" }}>
      <path d={d} fill="#14151f" />
    </svg>
  );
}
