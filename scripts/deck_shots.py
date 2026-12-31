"""Generate the three deck proof screenshots (startup / in-progress / failure)."""
import asyncio

from zeroday.tui import Deck


class DemoBrain:
    provider = "deepseek"
    model = "deepseek-chat"
    enabled = True
    config_warnings: list = []
    last_error = None

    def stream_chat(self, messages, **kw):
        for c in ["Hey! ", "I am ", "zeroday", " — ", "ready ", "when ", "you ", "are."]:
            yield c


class FailBrain(DemoBrain):
    def stream_chat(self, messages, **kw):
        self.last_error = ("HTTPError: 401 Client Error: Unauthorized for url: "
                           "https://api.deepseek.com/chat/completions")
        return
        yield  # pragma: no cover


async def pump(pilot, seconds):
    steps = int(seconds / 0.05)
    for _ in range(steps):
        await pilot.pause()
        await asyncio.sleep(0.05)


async def shot_startup():
    app = Deck()
    app._chat_llm = DemoBrain()
    async with app.run_test(size=(120, 34)) as pilot:
        await pump(pilot, 0.5)
        open("docs/deck-startup.svg", "w", encoding="utf-8").write(
            app.export_screenshot())


async def shot_progress():
    import zeroday.tui as tui_mod
    real_sleep = tui_mod.time.sleep
    tui_mod.time.sleep = lambda s: real_sleep(s * 8)  # slow demo clock for the shot
    try:
        app = Deck()
        async with app.run_test(size=(120, 34)) as pilot:
            await pump(pilot, 0.3)
            box = app.query_one("#composer")
            box.text = "/demo"
            await pilot.press("enter")
            await pump(pilot, 1.6)   # received completed, Planning running
            open("docs/deck-progress.svg", "w", encoding="utf-8").write(
                app.export_screenshot())
            await pump(pilot, 0.5)
    finally:
        tui_mod.time.sleep = real_sleep


async def shot_failure():
    app = Deck()
    app._chat_llm = FailBrain()
    async with app.run_test(size=(120, 34)) as pilot:
        await pump(pilot, 0.3)
        box = app.query_one("#composer")
        box.text = "Hey!"
        await pilot.press("enter")
        await pump(pilot, 1.2)
        open("docs/deck-failure.svg", "w", encoding="utf-8").write(
            app.export_screenshot())


async def main():
    await shot_startup()
    await shot_progress()
    await shot_failure()


asyncio.run(main())
print("svg x3 ok")
