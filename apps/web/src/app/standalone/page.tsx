import { BrowserWorkspace } from "@/components/browser/browser-workspace";

export const metadata = {
  title: "INFILINK Browser",
  description: "Standalone INFILINK browser experience."
};

export default function StandaloneBrowserPage() {
  return <BrowserWorkspace standalone />;
}
