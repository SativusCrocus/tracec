/* Browser subset of the supplied Tracec linter. Not a full X12 or FSMA validator. */
"use strict";
    function computePtiVoicePickCode(gtin14, lot, packDate = "") {
      const payload = `${gtin14.trim()}${lot.trim()}${packDate.trim()}`;
      let crc = 0x0000;
      for (let i = 0; i < payload.length; i++) {
        crc ^= payload.charCodeAt(i) & 0xff;
        for (let b = 0; b < 8; b++) {
          if (crc & 0x0001) {
            crc = (crc >>> 1) ^ 0xA001;
          } else {
            crc = crc >>> 1;
          }
        }
      }
      return String(crc % 10000).padStart(4, "0");
    }

    const FIXED_AIS = { "00": 18, "01": 14, "02": 14, "11": 6, "12": 6, "13": 6, "15": 6, "16": 6, "17": 6 };
    const VAR_AIS = { "10": 20, "21": 20, "30": 8, "37": 8 };

    function lintGs1Scans(rawText) {
      const lines = rawText.replace(/\r/g, "").split("\n");
      const findings = [];
      const lineSeverity = {};

      lines.forEach((rawLine, idx) => {
        const lineNum = idx + 1;
        const trimmed = rawLine.trim();
        if (!trimmed || trimmed.startsWith("#")) return;

        let vpcProvided = null;
        let barcodePart = trimmed;
        const vpcMatch = trimmed.match(/(?:\||\s+)VPC[:=](\d{2}-?\d{2})\b/i);
        if (vpcMatch) {
          vpcProvided = vpcMatch[1].replace("-", "");
          barcodePart = trimmed.slice(0, vpcMatch.index).trim();
        }

        const FNC1 = "\x1d";
        const norm = barcodePart.replace(/\\x1d/g, FNC1).replace(/<GS>/g, FNC1);
        const hasAim = norm.startsWith("]C1");
        const hasGs = norm.includes(FNC1);

        if (!hasAim && !hasGs) {
          lineSeverity[lineNum] = "ERROR";
          findings.push({
            code: "MISSING_FNC1_PREFIX",
            severity: "ERROR",
            line: lineNum,
            deductionMin: 100,
            deductionMax: 250,
            deductionLabel: "$100–$250/pallet",
            message: "Missing AIM ']C1' prefix and ASCII '\\x1d' FNC1 separator (plain Code 128 scanner misconfiguration).",
            remediation: "Enable GS1-128 AIM identifier (]C1) and ASCII GS (0x1D) transmission in handheld scanner config."
          });
        }

        let stream = hasAim ? norm.slice(3) : norm;
        if (stream.startsWith(FNC1)) stream = stream.slice(1);

        const ais = {};
        let pos = 0;
        while (pos < stream.length) {
          if (stream[pos] === FNC1) { pos++; continue; }
          if (pos + 2 > stream.length) break;
          const ai = stream.slice(pos, pos + 2);
          if (FIXED_AIS[ai]) {
            pos += 2;
            ais[ai] = stream.slice(pos, pos + FIXED_AIS[ai]);
            pos += FIXED_AIS[ai];
          } else if (VAR_AIS[ai]) {
            pos += 2;
            const nextGs = stream.indexOf(FNC1, pos);
            if (nextGs !== -1) {
              ais[ai] = stream.slice(pos, nextGs).slice(0, VAR_AIS[ai]);
              pos = nextGs + 1;
            } else {
              ais[ai] = stream.slice(pos, pos + VAR_AIS[ai]);
              pos += ais[ai].length;
            }
          } else {
            const nextGs = stream.indexOf(FNC1, pos);
            if (nextGs === -1) break;
            pos = nextGs + 1;
          }
        }

        const gtin = ais["01"];
        if (!/^\d{14}$/.test(gtin || "") || !ais["10"]) {
          lineSeverity[lineNum] = "ERROR";
          findings.push({code:"INCOMPLETE_GS1_INPUT",severity:"ERROR",line:lineNum,deductionMin:0,deductionMax:0,deductionLabel:"Not estimated",message:"Missing or malformed GTIN-14 or lot AI (10).",remediation:"Supply a supported GS1-128 PTI scan with GTIN and lot."});
        }
        const lot = ais["10"];
        const packDate = ais["13"] || ais["11"] || "";
        if (gtin && lot && vpcProvided !== null) {
          const expected = computePtiVoicePickCode(gtin, lot, packDate);
          if (vpcProvided !== expected) {
            lineSeverity[lineNum] = "ERROR";
            findings.push({
              code: "INVALID_PTI_VOICE_PICK",
              severity: "ERROR",
              line: lineNum,
              deductionMin: 100,
              deductionMax: 300,
              deductionLabel: "$100–$300/pallet",
              message: `PTI CRC-16 Voice Pick Code mismatch: label has '${vpcProvided}', expected '${expected}' for GTIN ${gtin} + Lot ${lot}.`,
              remediation: `Reprint PTI case label with CRC-16 Voice Pick Code '${expected}'.`
            });
          }
        }
      });

      return { fileType: "GS1_128", lines, findings, lineSeverity };
    }

    function lintEdi856(rawText) {
      const cleaned = rawText.replace(/\r/g, "").trim();
      const elemSep = cleaned.startsWith("ISA") ? cleaned[3] : "*";
      const isa = cleaned.startsWith("ISA") && cleaned.length >= 106 && cleaned.slice(0,105).split(elemSep).length === 17 && !cleaned.slice(0,105).includes("\n");
      const segTerm = isa ? cleaned[105] : (cleaned.includes("~") ? "~" : "\n");
      const rawLines = cleaned.split(segTerm).map(s => s.trim()).filter(Boolean);
      const findings = [];
      const lineSeverity = {};
      let currentHlLevel = null;
      let currentHlId = null;
      let currentParentHl = null;
      const packSscc = Object.create(null);
      const packLines = Object.create(null);
      const items = [];
      let currentItem = null;

      rawLines.forEach((rawLine, idx) => {
        const lineNum = idx + 1;
        const segText = rawLine.trim();
        if (!segText) return;
        const seg = segText.split(elemSep);
        const tag = (seg[0] || "").trim();

        if (tag === "HL") {
          currentHlId = (seg[1] || "").trim();
          currentParentHl = (seg[2] || "").trim() || null;
          currentHlLevel = (seg[3] || "").trim();
          if (currentHlLevel === "P" || currentHlLevel === "T") {
            packSscc[currentHlId] = null;
            packLines[currentHlId] = lineNum;
            currentItem = null;
          } else if (currentHlLevel === "I") {
            currentItem = {
              hlId: currentHlId,
              lineNum,
              gtin: null,
              lot: null,
              sscc: packSscc[currentParentHl] || null
            };
            items.push(currentItem);
          } else {
            currentItem = null;
          }
        } else if (tag === "N9") {
          const qual = (seg[1] || "").trim();
          const val = (seg[2] || "").trim();
          if (qual === "LO" && (!currentHlLevel || currentHlLevel === "S" || currentHlLevel === "O")) {
            lineSeverity[lineNum] = "ERROR";
            findings.push({
              code: "SHIPMENT_LEVEL_LOT_BUG",
              severity: "ERROR",
              line: lineNum,
              deductionMin: 250,
              deductionMax: 500,
              deductionLabel: "$250–$500/pallet",
              message: `N9*LO*${val} placed at HL level '${currentHlLevel || "HEADER"}' above Pack/Item level — unsafe for mixed pallets under the selected mixed-pallet lint rule.`,
              remediation: "Remove Shipment-level N9*LO and map Traceability Lot Code to item-level LIN*...*LT*<TLC>."
            });
          }
        } else if (tag === "MAN") {
          const qual = (seg[1] || "").trim();
          const val = (seg[2] || "").trim();
          if (qual === "GM") {
            let digits = val;
            if (digits.length === 20 && digits.startsWith("00")) digits = digits.slice(2);
            if (/^\d{18}$/.test(digits)) {
              if ((currentHlLevel === "P" || currentHlLevel === "T") && currentHlId) {
                packSscc[currentHlId] = digits;
              } else if (currentItem) {
                currentItem.sscc = digits;
              }
            } else {
              lineSeverity[lineNum] = "WARNING";
              findings.push({
                code: "CHARGEBACK_RISK_MISSING_SSCC",
                severity: "WARNING",
                line: lineNum,
                deductionMin: 100,
                deductionMax: 500,
                deductionLabel: "$100–$500/pallet",
                message: `MAN*GM value '${val}' does not have the expected 18-digit SSCC format.`,
                remediation: "Populate MAN*GM with a valid 18-digit (or 00 + 18-digit) SSCC-18."
              });
            }
          }
        } else if (tag === "LIN") {
          if (!currentItem) {
            currentItem = {
              hlId: currentHlId || "0",
              lineNum,
              gtin: null,
              lot: null,
              sscc: packSscc[currentHlId] || packSscc[currentParentHl] || null
            };
            items.push(currentItem);
          } else {
            currentItem.linLineNum = lineNum;
          }
          for (let i = 2; i + 1 < seg.length; i += 2) {
            const q = (seg[i] || "").trim();
            const v = (seg[i + 1] || "").trim();
            if (["UK", "UP", "EN", "UA"].includes(q)) currentItem.gtin = v;
            if (q === "LT") currentItem.lot = v;
          }
        }
      });

      Object.keys(packSscc).forEach(packHl => {
        if (!packSscc[packHl]) {
          const ln = packLines[packHl];
          lineSeverity[ln] = "WARNING";
          findings.push({
            code: "CHARGEBACK_RISK_MISSING_SSCC",
            severity: "WARNING",
            line: ln,
            deductionMin: 100,
            deductionMax: 500,
            deductionLabel: "$100–$500/pallet",
            message: `Pack/Tare HL*${packHl} is missing an 18-digit MAN*GM SSCC-18 pallet ID.`,
            remediation: "Insert MAN*GM*<18-digit SSCC-18> immediately under every Pack (HL*P) loop."
          });
        }
      });

      items.forEach(item => {
        if (!item.lot) {
          const ln = item.linLineNum || item.lineNum;
          lineSeverity[ln] = "ERROR";
          findings.push({
            code: "CHARGEBACK_RISK_MISSING_LOT",
            severity: "ERROR",
            line: ln,
            deductionMin: 150,
            deductionMax: 500,
            deductionLabel: "$150–$500/pallet",
            message: `Item HL*${item.hlId} (GTIN ${item.gtin || "N/A"}) is missing pack/item-level LIN*LT Traceability Lot Code.`,
            remediation: "Add LT*<TLC> qualifier pair inside the item-level LIN segment."
          });
        }
      });

      if (!rawLines.some(s => s.split(elemSep)[0] === "ST" && s.split(elemSep)[1] === "856") || !items.length) {
        lineSeverity[1] = "ERROR";
        findings.push({code:"INCOMPLETE_ASN",severity:"ERROR",line:1,deductionMin:0,deductionMax:0,deductionLabel:"Not estimated",message:"No ST 856 transaction or item loop was found.",remediation:"Supply a complete supported X12 856 ASN."});
      }
      return { fileType: "EDI_856", lines: rawLines, findings, lineSeverity };
    }

    function runLinter(rawText) {
      const t0 = performance.now();
      const trimmed = rawText.trim();
      let result;
      if (!trimmed) {
        result = { fileType: "EMPTY", lines: [], findings: [], lineSeverity: {} };
      } else if (trimmed.startsWith("ISA") || trimmed.includes("ST*856") || trimmed.includes("HL*")) {
        result = lintEdi856(rawText);
      } else {
        result = lintGs1Scans(rawText);
        if (!result.lines.some(s => s.trim() && !s.trim().startsWith("#"))) {
          result.findings.push({code:"NO_SCAN_DATA",severity:"ERROR",line:1,deductionMin:0,deductionMax:0,deductionLabel:"Not estimated",message:"No scan data found.",remediation:"Paste a supported scan or ASN."});
          result.lineSeverity[1] = "ERROR";
        }
      }
      for (const f of result.findings) {
        if (f.severity === "ERROR" || !result.lineSeverity[f.line]) result.lineSeverity[f.line] = f.severity;
      }
      result.elapsedMs = performance.now() - t0;
      return result;
    }
const DEMO_BAD = ["ST*856*0001","BSN*00*DEMO-BAD*20260315*0900","HL*1**S","N9*LO*DEMO-MIXED","HL*2*1*O","HL*3*2*P","HL*4*3*I","LIN*1*UK*00012345600012","SN1*1*60*CA","SE*10*0001"].join("~\n")+"~";
const DEMO_CLEAN = ["ST*856*0002","BSN*00*DEMO-CLEAN*20260315*0900","HL*1**S","HL*2*1*O","HL*3*2*P","MAN*GM*000123456000000012","HL*4*3*I","LIN*1*UK*00012345600012*LT*DEMO-LOT-A","SN1*1*60*CA","SE*10*0002"].join("~\n")+"~";
const DEMO_SCAN = "010001234560001210DEMO-LOT-A|VPC=0000\n]C1010001234560001210DEMO-LOT-A\\x1d13260315|VPC="+computePtiVoicePickCode("00012345600012","DEMO-LOT-A","260315");
if (typeof module !== "undefined") module.exports = {runLinter, computePtiVoicePickCode, DEMO_BAD, DEMO_CLEAN, DEMO_SCAN};
