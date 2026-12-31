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
    """A config check in progress: the request is pending a file."""
    app = Deck()
    async with app.run_test(size=(120, 34)) as pilot:
        await pump(pilot, 0.3)
        box = app.query_one("#composer")
        box.text = "can you check this local config for missing required settings?"
        await pilot.press("enter")
        await pump(pilot, 0.5)
        open("docs/deck-progress.svg", "w", encoding="utf-8").write(
            app.export_screenshot())


async def shot_result():
    """The same request resumed with a file: tree complete, findings in Chat."""
    app = Deck()
    async with app.run_test(size=(120, 34)) as pilot:
        await pump(pilot, 0.3)
        box = app.query_one("#composer")
        box.text = "can you check this local config for missing required settings?"
        await pilot.press("enter")
        await pump(pilot, 0.4)
        box.text = "use docs/sample-broken-config.json"
        await pilot.press("enter")
        await pump(pilot, 0.6)
        open("docs/deck-result.svg", "w", encoding="utf-8").write(
            app.export_screenshot())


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


async def shot_settings():
    app = Deck()
    async with app.run_test(size=(120, 34)) as pilot:
        await pump(pilot, 0.3)
        app.action_settings()
        await pump(pilot, 0.5)
        # open Advanced so the protocol/base URL row is visible
        try:
            adv = app.screen.query_one("#advanced")
            adv.collapsed = False
            await pump(pilot, 0.3)
            app.screen.query_one("#settings-panel").scroll_end(animate=False)
            await pump(pilot, 0.3)
        except Exception:
            pass
        open("docs/deck-settings.svg", "w", encoding="utf-8").write(
            app.export_screenshot())


async def main():
    await shot_startup()
    await shot_progress()
    await shot_result()
    await shot_failure()
    await shot_settings()


asyncio.run(main())
print("svg x3 ok")
