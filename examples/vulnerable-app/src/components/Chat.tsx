// DEMO ONLY: deliberately insecure. The key below is fake.
import OpenAI from "openai";
import { useState } from "react";

// BAD: secret key shipped to every visitor's browser
const openai = new OpenAI({
  apiKey: "sk-proj-DEMOfakeKeyNotRealDoNotUse0123456789",
  dangerouslyAllowBrowser: true,
});

export default function Chat() {
  const [reply, setReply] = useState("");

  async function send(message: string) {
    const out = await openai.chat.completions.create({
      model: "gpt-4o-mini",
      messages: [{ role: "user", content: message }],
    });
    setReply(out.choices[0].message.content ?? "");
  }

  // BAD: renders model output as raw HTML (XSS)
  return <div dangerouslySetInnerHTML={{ __html: reply }} />;
}
