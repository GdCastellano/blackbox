import { useEffect, useRef, useState } from "react";
import uPlot from "uplot";
import "uplot/dist/uPlot.min.css";

/**
 * Thin React wrapper around uPlot: measures the container, creates/destroys
 * the plot only when the memoized `data` or `options` change, and reports the
 * cursor index on chart A (post-mortem scrubber).
 */
export function UChart({
  data,
  options,
  height,
  onCursorIndex,
}: {
  data: uPlot.AlignedData;
  options: Omit<uPlot.Options, "width" | "height">;
  height: number;
  onCursorIndex?: (index: number | null) => void;
}) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const callbackRef = useRef(onCursorIndex);
  callbackRef.current = onCursorIndex;
  const [width, setWidth] = useState(0);

  useEffect(() => {
    const element = containerRef.current;
    if (!element) return;
    const measure = () => setWidth(Math.floor(element.getBoundingClientRect().width));
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    const element = containerRef.current;
    if (!element || width <= 0) return;

    const mergedOptions: uPlot.Options = {
      ...options,
      width,
      height,
      hooks: {
        ...(options.hooks ?? {}),
        setCursor: [
          (plot) => {
            const index = plot.cursor.idx;
            if (index != null) callbackRef.current?.(index);
          },
        ],
      },
    };

    const plot = new uPlot(mergedOptions, data, element);
    return () => {
      plot.destroy();
    };
  }, [width, height, options, data]);

  return <div ref={containerRef} style={{ height }} className="w-full" />;
}
