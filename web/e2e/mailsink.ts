// A small SMTP server for the browser tests: it takes what Tugra sends over
// STARTTLS and keeps the messages in memory, so that a test can read the code
// that the email carries. It is the server of a test and nothing else: no
// relay, no authentication, no storage. The certificate is the one that
// playwright.config.ts made and gave to the server as its trust store.

import { readFileSync } from "node:fs";
import net from "node:net";
import { join } from "node:path";
import tls from "node:tls";

export interface Mail {
  to: string;
  text: string;
}

export interface MailSink {
  port: number;
  /** The messages that arrived for `to`, oldest first. */
  to(to: string): Mail[];
  /** The 8-digit enrolment code of the next message for `to` after `seen` messages, shown as `1234 5678` in the text. */
  code(to: string, seen?: number): Promise<string>;
  close(): Promise<void>;
}

/** Quoted-printable, as the server of Tugra sends the text. */
function unquote(raw: string): string {
  return raw.replace(/=\r?\n/g, "").replace(/=([0-9A-F]{2})/g, (_, h: string) => String.fromCharCode(Number.parseInt(h, 16)));
}

export async function startMailSink(): Promise<MailSink> {
  const dir = process.env.TUGRA_E2E_MAIL_DIR ?? "";
  const context = tls.createSecureContext({ cert: readFileSync(join(dir, "cert.pem")), key: readFileSync(join(dir, "key.pem")) });
  const mails: Mail[] = [];
  const sockets = new Set<net.Socket>();

  const serve = (socket: net.Socket): void => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    let stream: net.Socket = socket;
    let secure = false;
    let buffer = "";
    let data: string | undefined;
    let to = "";
    const say = (line: string) => stream.write(`${line}\r\n`);
    const onData = (chunk: Buffer) => {
      buffer += chunk.toString("latin1");
      for (;;) {
        if (data !== undefined) {
          const end = buffer.indexOf("\r\n.\r\n");
          if (end < 0) return;
          const message = buffer.slice(0, end);
          buffer = buffer.slice(end + 5);
          data = undefined;
          mails.push({ to, text: unquote(message.replace(/\r\n\.\./g, "\r\n.")) });
          say("250 queued");
          continue;
        }
        const eol = buffer.indexOf("\r\n");
        if (eol < 0) return;
        const line = buffer.slice(0, eol);
        buffer = buffer.slice(eol + 2);
        const verb = line.slice(0, 4).toUpperCase();
        if (verb === "EHLO" || verb === "HELO") {
          stream.write(secure ? "250 localhost\r\n" : "250-localhost\r\n250 STARTTLS\r\n");
        } else if (verb === "STAR") {
          say("220 ready");
          const upgraded = new tls.TLSSocket(socket, { isServer: true, secureContext: context });
          upgraded.on("data", onData);
          upgraded.on("error", () => socket.destroy());
          stream = upgraded;
          secure = true;
          buffer = "";
          socket.removeListener("data", onData);
          return;
        } else if (verb === "MAIL") {
          // Tugra sends only over TLS: a message before STARTTLS is a bug of the test or of Tugra.
          say(secure ? "250 ok" : "530 start TLS first");
        } else if (verb === "RCPT") {
          to = line.slice(line.indexOf("<") + 1, line.lastIndexOf(">")).toLowerCase();
          say("250 ok");
        } else if (verb === "DATA") {
          data = "";
          say("354 go on");
        } else if (verb === "QUIT") {
          say("221 bye");
          stream.end();
          return;
        } else {
          say("250 ok");
        }
      }
    };
    socket.on("data", onData);
    socket.on("error", () => undefined);
    say("220 localhost ready");
  };

  const server = net.createServer(serve);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as net.AddressInfo).port;
  const sink: MailSink = {
    port,
    to: (address) => mails.filter((m) => m.to === address.toLowerCase()),
    async code(address, seen = 0) {
      for (let i = 0; i < 100; i++) {
        const mail = sink.to(address)[seen];
        if (mail !== undefined) {
          const found = /\b(\d{4}) (\d{4})\b/.exec(mail.text);
          if (found === null) throw new Error("the message has no code");
          return `${found[1]}${found[2]}`;
        }
        await new Promise((r) => setTimeout(r, 100));
      }
      throw new Error(`no message for ${address}`);
    },
    close: () =>
      new Promise<void>((resolve) => {
        for (const s of sockets) s.destroy();
        server.close(() => resolve());
      }),
  };
  return sink;
}
