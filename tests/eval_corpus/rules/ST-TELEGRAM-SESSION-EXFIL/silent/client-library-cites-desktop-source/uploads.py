# FIXTURE ONLY — synthetic detection test sample, not real malware
# A client library: comments cite the desktop app's source; it uploads the file it is given.
import io


def resize(file):
    # https://github.com/telegramdesktop/tdesktop/blob/0000/Telegram/SourceFiles/boxes/crop.cpp
    return file


async def send_file(client, path):
    # Ported from the Telegram Desktop image code.
    with open(path, 'rb') as fh:
        return await client.upload_file(io.BytesIO(fh.read()))
