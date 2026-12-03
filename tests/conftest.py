import pytest

from hastavex.ui.main_window import MainWindow


@pytest.fixture
def window(qtbot):
    win = MainWindow(autostart_proxy=False)
    win.ask_before_discarding = False
    qtbot.addWidget(win)
    yield win
    win.close()
