import { describe, expect, test } from "bun:test";
import { gotoCandidateRows, type DeviceElement, type DeviceRead } from "../src/extensions/device-tools.js";

function element(label: string, overrides: Partial<DeviceElement> = {}): DeviceElement {
  return {
    index: null,
    label,
    desc: "",
    ident: "",
    cls: "Cell",
    frame: [16, 200, 361, 44],
    ...overrides,
  };
}

function readOf(els: DeviceElement[], title = "Settings"): DeviceRead {
  return { els, text: JSON.stringify({ title }) };
}

describe("goto candidate rows", () => {
  test("offers only tappable navigation labels: no title, back button, switch, or subtitle", () => {
    const rows = gotoCandidateRows(readOf([
      element("Settings", { cls: "StaticText", frame: [16, 62, 361, 44] }),
      element("Appearance", { frame: [16, 200, 361, 44] }),
      element("General", { frame: [16, 250, 361, 44] }),
      element("Automatic", { cls: "Switch", frame: [330, 300, 47, 30] }),
      element("Apple Account, Sign in to access your iCloud data, the App Store, Apple services, and more.", { frame: [16, 130, 361, 50] }),
      element("", { desc: "apple.id", ident: "apple.id", frame: [16, 110, 361, 18] }),
      element("Settings", { desc: "Back", ident: "BackButton", cls: "Button", frame: [16, 62, 44, 44] }),
    ]), { width: 393, height: 852 });
    expect(rows).toEqual(["Appearance", "General"]);
  });

  test("deduplicates a row and its nested label and stops at the cap", () => {
    const els = [
      element("Appearance", { frame: [16, 200, 361, 44] }),
      element("Appearance", { cls: "StaticText", frame: [36, 214, 164, 20] }),
      ...Array.from({ length: 20 }, (_, i) => element(`Row ${i}`, { frame: [16, 250 + i * 44, 361, 44] })),
    ];
    const rows = gotoCandidateRows(readOf(els), { width: 393, height: 852 });
    expect(rows.filter((row) => row === "Appearance")).toHaveLength(1);
    expect(rows).toHaveLength(12);
    expect(rows[0]).toBe("Appearance");
  });
});
