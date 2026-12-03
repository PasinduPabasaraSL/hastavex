import sys

from PySide6.QtWidgets import QApplication

from hastavex import APP_NAME, __version__
from hastavex.ui.main_window import MainWindow


def run() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(__version__)
    app.setOrganizationName(APP_NAME)

    window = MainWindow()
    window.show()
    return app.exec()
