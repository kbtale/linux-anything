import os
from pathlib import Path
import sys

if "--portal" in sys.argv:
    os.environ["GTK_USE_PORTAL"] = "1"

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, Gtk


class Editor(Gtk.Window):
    def __init__(self, mode):
        super().__init__(title="Local Notes")
        self.mode = mode
        self.path = Path.cwd() / "notes.txt"
        self.set_default_size(480, 112)
        self.connect("destroy", Gtk.main_quit)
        self.connect("key-press-event", self.key)
        layout = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin=16)
        self.add(layout)
        self.document = Gtk.Entry()
        self.document.set_visibility(mode != "--password")
        accessible = self.document.get_accessible()
        accessible.set_name("Document")
        if hasattr(accessible, "set_accessible_id"):
            accessible.set_accessible_id("document")
        layout.pack_start(self.document, False, False, 0)
        bar = Gtk.Box(spacing=12)
        layout.pack_start(bar, False, False, 0)
        buttons = [("Open", self.open_notes), ("Save", self.save), ("Close", self.close)]
        if mode == "--duplicate":
            buttons.append(("Open", self.open_notes))
        for name, action in buttons:
            button = Gtk.Button(label=name)
            button.connect("clicked", lambda _, fn=action: fn())
            bar.pack_start(button, False, False, 0)
        css = Gtk.CssProvider()
        color = "#b00000" if mode == "--tint" else "#f7f7f7"
        css.load_from_data(f"window {{ background-color: {color}; }}".encode())
        self.get_style_context().add_provider(css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        self.show_all()
        self.document.grab_focus()
        self.present()

    def key(self, widget, event):
        if event.keyval == Gdk.KEY_F2:
            self.open_notes()
        elif event.keyval == Gdk.KEY_End:
            self.document.set_position(-1)
        elif event.keyval == Gdk.KEY_F4:
            self.save()
        else:
            return False
        return True

    def open_notes(self):
        if self.mode == "--dialog":
            dialog = Gtk.Dialog(title="Open document", transient_for=self, modal=True)
            dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
            dialog.add_button("Open", Gtk.ResponseType.OK)
            dialog.get_content_area().add(Gtk.Label(label="Read notes.txt?", margin=18))
            def respond(widget, response):
                widget.destroy()
                if response == Gtk.ResponseType.OK:
                    self.read_notes()

            dialog.connect("response", respond)
            dialog.show_all()
            return
        if self.mode == "--portal":
            self.document.hide()
            self.picker = Gtk.FileChooserNative.new("Open notes.txt", self, Gtk.FileChooserAction.OPEN,
                                                    "Open", "Cancel")
            self.picker.set_current_folder(str(self.path.parent))
            self.picker.connect("response", self.selected)
            self.picker.show()
            return
        self.read_notes()

    def selected(self, picker, response):
        if response == Gtk.ResponseType.ACCEPT:
            selected = picker.get_filename()
            if selected and Path(selected).samefile(self.path):
                self.document.show()
                self.read_notes()
                return
        self.set_title("File selection cancelled or mismatched")
        self.destroy()

    def read_notes(self):
        if self.mode == "--stream":
            with self.path.open(encoding="utf8") as reader:
                value = reader.read()
        else:
            value = self.path.read_text(encoding="utf8")
        self.document.set_text(value[:4] if self.mode == "--truncate" else value)
        self.document.grab_focus()
        self.document.set_position(0)

    def save(self):
        if self.mode == "--forget":
            return
        value = self.document.get_text()
        if self.mode == "--stream":
            with self.path.open("w", encoding="utf8") as writer:
                writer.write(value)
        else:
            self.path.write_text(value, encoding="utf8")


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    editor = Editor(mode)
    Gtk.main()
