(() => {
  const CHANNELS = [
    {
      id: "email",
      label: "Email",
      inputType: "textarea",
      placeholder: "Paste suspicious email subject, sender address, and body...",
      helper: "Sends email text to Gemini 2.5 Flash to inspect phishing headers, impersonation, and links.",
    },
    {
      id: "phone",
      label: "Phone",
      inputType: "text",
      placeholder: "Enter phone number and caller context (e.g. +91-9876543210 calling as bank officer)...",
      helper: "Analyzes caller claims, number context, and reported impersonation tactics.",
    },
    {
      id: "message",
      label: "Message",
      inputType: "textarea",
      placeholder: "Paste SMS, WhatsApp, or Telegram message...",
      helper: "Inspects text messages for urgency, fake jobs, lottery traps, and OTP theft.",
    },
    {
      id: "upi",
      label: "UPI ID",
      inputType: "text",
      placeholder: "Enter UPI ID and context (e.g. claim.prize@oksbi asking for PIN)...",
      helper: "Evaluates payment handles, collect-request wording, and impersonation signals.",
    },
    {
      id: "qr",
      label: "QR",
      inputType: "file",
      accept: "image/*",
      placeholder: "Optional: paste QR payment URI or context...",
      helper: "Upload a QR code image or paste its decoded text for multimodal Gemini inspection.",
    },
    {
      id: "link",
      label: "Link",
      inputType: "text",
      placeholder: "Paste URL (e.g. https://example.com/verify)...",
      helper: "Checks URLs for domain spoofing, shorteners, suspicious TLDs, and phishing patterns.",
    },
    {
      id: "photo",
      label: "Photo",
      inputType: "file",
      accept: "image/*",
      placeholder: "Optional: describe where you received this photo...",
      helper: "Upload a photo (ID badge, parcel label, notice) for Gemini vision analysis.",
    },
    {
      id: "screenshot",
      label: "Screenshot",
      inputType: "file",
      accept: "image/*",
      placeholder: "Optional: add context about this chat or payment screenshot...",
      helper: "Upload a WhatsApp, SMS, or payment screenshot for OCR and scam analysis via Gemini.",
    },
    {
      id: "document",
      label: "Document",
      inputType: "file",
      accept: ".pdf,.txt,image/*",
      placeholder: "Optional: paste key text or context from the document...",
      helper: "Upload a PDF, text document, or image notice for real-time fraud inspection.",
    },
  ];

  const LEARN_GUIDES = [
    {
      title: "UPI & QR Code Scams",
      badge: "Payment Fraud",
      summary:
        "Fraudsters send collect requests or QR codes claiming cashback or refunds. Entering your UPI PIN always sends money out—never receives it.",
      tips: [
        "You never need a UPI PIN to receive money.",
        "Always check whether your app says 'Pay' or 'Receive'.",
      ],
    },
    {
      title: "Phishing Emails & Lookalike Links",
      badge: "Phishing",
      summary:
        "Fake URLs mimic banks, delivery services, or tax portals to harvest passwords, PAN details, and card OTPs.",
      tips: [
        "Inspect the exact domain name before the first slash.",
        "Open your official banking app directly instead of clicking links.",
      ],
    },
    {
      title: "Fake Job & Task Scams",
      badge: "Fraud",
      summary:
        "Unsolicited offers promising high daily pay for liking videos or rating hotels, followed by requests for refundable task deposits.",
      tips: [
        "Legitimate employers never ask candidates to pay fees to get paid.",
        "Avoid moving job interviews into anonymous Telegram groups.",
      ],
    },
    {
      title: "Digital Arrest & Authority Threats",
      badge: "Threat",
      summary:
        "Callers impersonate police, CBI, or customs on video calls claiming an arrest warrant and demanding immediate transfers.",
      tips: [
        "Law enforcement never conducts arrests over WhatsApp or Skype video.",
        "Hang up immediately, inform family, and call 1930.",
      ],
    },
  ];

  const QUIZ_QUESTIONS = [
    {
      question:
        "You receive an SMS: 'Your bank KYC expired. Account blocked tonight! Update at bit.ly/kyc-now'. What should you do?",
      options: [
        "Click the link quickly before tonight",
        "Ignore the link and check directly inside your official bank app",
        "Reply with your PAN card photo",
      ],
      correctIndex: 1,
      explanation:
        "Banks do not send shortened bit.ly links threatening same-night account blocks. Always verify inside the official bank app.",
    },
    {
      question:
        "A buyer sends you a QR code and says 'Scan and enter UPI PIN to receive ₹5,000'. Is this safe?",
      options: [
        "Yes, scanning QR codes is required to receive payments",
        "No! Entering your UPI PIN authorizes a payment OUT of your account",
        "Only if you enter half the amount",
      ],
      correctIndex: 1,
      explanation:
        "You never scan a QR code or enter your UPI PIN to receive money. That QR code will debit your account.",
    },
    {
      question:
        "If someone loses money to cyber fraud in India, which helpline should they contact immediately?",
      options: ["1930 (and cybercrime.gov.in)", "101", "198"],
      correctIndex: 0,
      explanation:
        "Calling 1930 immediately and reporting on cybercrime.gov.in helps freeze the fraudster's account quickly.",
    },
  ];

  function fileToBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const result = String(reader.result || "");
        const commaIdx = result.indexOf(",");
        resolve({
          name: file.name,
          mimeType: file.type || "application/octet-stream",
          base64: commaIdx >= 0 ? result.slice(commaIdx + 1) : result,
        });
      };
      reader.onerror = () => reject(new Error("Could not read the selected file."));
      reader.readAsDataURL(file);
    });
  }

  async function analyzeWithGemini(channelLabel, text, fileObj, language) {
    const core = window.ScamShieldCore;
    const t = core ? core.getStrings() : null;
    const fallbackError =
      (t && t.errors && t.errors.onlineRequired) ||
      "Online mode required - Please add Gemini API Key";

    let encodedFile = null;
    if (fileObj) {
      encodedFile = await fileToBase64(fileObj);
    }

    let response;
    try {
      response = await core.authFetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          channel: channelLabel,
          text: String(text || "").trim(),
          file: encodedFile,
          language: language || (core ? core.getLanguage() : "en"),
        }),
      });
    } catch (err) {
      if (err && err.message) throw err;
      throw new Error(fallbackError);
    }

    let payload = null;
    try {
      payload = await response.json();
    } catch {
      throw new Error(fallbackError);
    }

    if (!response.ok) {
      const serverMsg = payload && payload.error ? String(payload.error) : "";
      if (serverMsg.startsWith("Online mode required") && fallbackError) {
        throw new Error(fallbackError);
      }
      throw new Error(serverMsg || fallbackError);
    }

    return payload;
  }

  async function translateResultWithGemini(item, targetLang) {
    const core = window.ScamShieldCore;
    const response = await core.authFetch("/api/translate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        scanId: item.id,
        language: targetLang,
        reasons: item.reasons,
        suspicious_elements: item.suspicious_elements,
        link_analysis: item.link_analysis,
        how_the_fraud_works: item.how_the_fraud_works,
        recommendations: item.recommendations,
        sources: item.sources,
      }),
    });
    const payload = await response.json();
    if (!response.ok) {
      throw new Error((payload && payload.error) || "Translation failed");
    }
    return payload;
  }

  window.ScamShieldChannels = {
    CHANNELS,
    LEARN_GUIDES,
    QUIZ_QUESTIONS,
    analyzeWithGemini,
    translateResultWithGemini,
  };
})();
