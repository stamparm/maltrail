# Alert channels

Where Maltrail can send alerts, and how to get what the form asks for. Send a test message after you fill it in.

Webhook addresses, bot tokens and passwords are secrets. Anyone who has one can post in your name.

## Email

You need the outgoing (SMTP) server of your mail provider.

1. Look up the server name, the port and the encryption in the provider's help. Port 587 goes with STARTTLS, port 465 with TLS.
2. Enter the username and password of the account that sends. Leave both empty if your own mail server needs no login.
3. Some providers refuse the normal password here and want an app password. For Gmail, turn on 2-Step Verification and then create one at [App passwords](https://support.google.com/accounts/answer/185833).
4. **From** is one plain address, usually the one of that account. **To** takes several addresses with commas.

With encryption set to `none`, the password and the message can be read on the way. Use it only inside your own network.

## Slack

1. Open [api.slack.com/apps](https://api.slack.com/apps) and create an app in your workspace.
2. In the app's settings select **Incoming Webhooks** and turn on **Activate Incoming Webhooks**.
3. Click **Add New Webhook to Workspace**, pick the channel and select **Authorize**. For a private channel you have to be in it.
4. Copy the address under **Webhook URLs for Your Workspace**. It starts with `https://hooks.slack.com/services/`.

One webhook posts to one channel. Slack turns off webhook addresses it finds published on the internet.

## Microsoft Teams

Teams uses a workflow for this. The old connector addresses (`webhook.office.com`) stopped working in May 2026.

1. Next to the channel's name select **More options (...)** and then **Workflows**.
2. Pick the template **Send webhook alerts to a channel**. For a chat, pick **Send webhook alerts to a chat**.
3. Choose the team and channel, or the chat, and select **Save**.
4. Copy the webhook address it shows.

Do not pick a template "from specific people" or "from people in an org". Those want a Microsoft login, which Maltrail does not have.

Teams only confirms that the workflow started. If the test is accepted but nothing appears in the channel, look at the workflow's run history.

## Telegram

1. Write `/newbot` to [@BotFather](https://t.me/botfather) and answer its questions. It gives you the bot token.
2. Open your new bot and send it any message. For a group, add the bot to the group and write `/start@your_bot` there, with the bot's own username.
3. Open `https://api.telegram.org/bot<token>/getUpdates` in a browser, with your token in place of `<token>`.
4. The chat ID is the number after `"chat":{"id":`. For a group it is negative, and the minus belongs to it.

For a public channel, add the bot as an administrator and use the channel's `@name` as the chat ID.

A group can get a new ID when Telegram turns it into a supergroup. Repeat steps 2 to 4 then.

## Discord

You need the **Manage Webhooks** permission in the channel.

1. Open the channel's settings and select **Integrations**, then **Webhooks**.
2. Create a webhook, and give it a name if you like.
3. Copy its address. It starts with `https://discord.com/api/webhooks/`.

For a forum channel, add `?thread_id=` and the ID of the thread to the end of the address.

## Webhook

An HTTP POST to any address, for example your own script. An answer from 200 to 299 means delivered. Redirects are not followed, so enter the final address.

Without a body format, the body is JSON with `kind`, `title`, `text`, `severity`, `link` and `fields`. An alert about a threat also has the event's own values, such as `src_ip` and `trail`.

To send something else, write the body as a Python format string:

```
{"text": "%(severity)s: %(src_ip)s -> %(trail)s (%(info)s)"}
```

- Names: `title`, `text`, `severity`, `link`, `kind`, `json`, `timestamp`, `time`, `sensor`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `proto`, `type`, `trail`, `info`, `reference` and `threat`.
- `%(json)s` is the whole JSON body from above.
- A percent sign is written as `%%`.
- A name the message has no value for stays empty. A sensor alert has no `trail`, for example.
- In a body that starts with `{` or `[`, put each name in double quotes, except `%(json)s` and `%(timestamp)s`. The values are escaped for JSON.

If the other side wants a token, enter the header it asks for. For example the name `Authorization` and the value `Bearer` with the token after it.

## When it does not arrive

The test message shows the answer of the other side.

- **No answer from ...** means the server could not be reached. Check the address, the firewall and the proxy (`PROXY_ADDRESS`). Email does not go through the proxy.
- **The certificate of ... was not accepted** means its name is wrong, it has expired, or it is signed by nobody this machine trusts. For your own certificate authority, add its certificate to the system's trusted ones.
- **401**, **403**, **404** or **410** usually mean the address or the token is no longer valid. Make a new one.
- **429** means too many messages. Maltrail waits and sends it again.
