import { useEffect, useRef, useState } from "react";
import { CircleAlert, CircleCheck, Info } from "lucide-react";

export interface ToastMessage {
  text: string;
  tone: "success" | "error" | "info";
}

export function useToast() {
  const [toast, setToast] = useState<ToastMessage | null>(null);
  const timerRef = useRef<number | null>(null);

  useEffect(
    () => () => {
      if (timerRef.current != null) window.clearTimeout(timerRef.current);
    },
    [],
  );

  const showToast = (text: string, tone: ToastMessage["tone"] = "info") => {
    setToast({ text, tone });
    if (timerRef.current != null) window.clearTimeout(timerRef.current);
    timerRef.current = window.setTimeout(() => setToast(null), 7000);
  };

  const dismiss = () => setToast(null);

  return { toast, showToast, dismiss };
}

export function Toast({
  toast,
  onDismiss,
}: {
  toast: ToastMessage | null;
  onDismiss?: () => void;
}) {
  if (!toast) return null;
  const toneClass =
    toast.tone === "success"
      ? "border-healthy/30 text-healthy"
      : toast.tone === "error"
        ? "border-critical/35 text-critical"
        : "border-line text-muted";
  const Icon = toast.tone === "success" ? CircleCheck : toast.tone === "error" ? CircleAlert : Info;

  return (
    <div
      role="status"
      className="fixed right-5 bottom-5 z-50 max-w-[440px]"
      onClick={onDismiss}
    >
      <div className={`panel flex items-start gap-2.5 px-3.5 py-2.5 shadow-2xl shadow-black/50 ${toneClass}`}>
        <Icon className="mt-0.5 h-4 w-4 shrink-0" />
        <div className="num min-w-0 text-[11.5px] leading-relaxed break-all text-zinc-200">
          {toast.text}
        </div>
      </div>
    </div>
  );
}
