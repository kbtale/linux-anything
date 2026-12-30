using System;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

class Editor : Form {
    readonly TextBox document = new TextBox();
    readonly string mode;
    const string PathName = "notes.txt";

    protected override bool ShowWithoutActivation {
        get { return true; }
    }

    Editor(string mode) {
        this.mode = mode;
        Text = "Local Notes";
        TopMost = Array.IndexOf(Environment.GetCommandLineArgs(), "--visible") >= 0;
        if (mode == "--tint") BackColor = Color.Firebrick;
        if (mode == "--delayed-tint") {
            var paint = new Timer { Interval = 450 };
            paint.Tick += delegate {
                paint.Stop();
                BackColor = Color.Firebrick;
                Refresh();
                paint.Dispose();
            };
            Shown += delegate { paint.Start(); };
        }
        ClientSize = new Size(480, 112);
        ShowInTaskbar = false;
        StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Segoe UI", 10);
        KeyPreview = true;
        document.Name = "document";
        document.AccessibleName = "Document";
        document.SetBounds(16, 16, 448, 30);
        document.UseSystemPasswordChar = mode == "--password";
        Controls.Add(document);
        AddButton("Open", 16, delegate { OpenDocument(); });
        AddButton("Save", 122, delegate { SaveDocument(); });
        var shortcuts = new Label { Text = "F2   Open       F4   Save", AutoSize = true };
        shortcuts.Location = new Point(280, 68);
        Controls.Add(shortcuts);
        if (mode == "--duplicate") AddButton("Open", 228, delegate { OpenDocument(); });
    }

    void AddButton(string name, int x, EventHandler click) {
        var button = new Button { Text = name, AccessibleName = name };
        button.SetBounds(x, 60, 94, 34);
        button.Click += click;
        Controls.Add(button);
    }

    void OpenDocument() {
        string content;
        if (mode == "--stream") {
            using (var reader = File.OpenText(PathName)) content = reader.ReadToEnd();
        } else {
            content = File.ReadAllText(PathName);
        }
        document.Text = mode == "--truncate" ? content.Substring(0, Math.Min(4, content.Length)) : content;
        document.SelectionStart = 0;
        document.SelectionLength = 0;
    }

    void SaveDocument() {
        if (mode == "--stream") {
            using (var writer = File.CreateText(PathName)) writer.Write(document.Text);
        } else if (mode != "--forget") {
            File.WriteAllText(PathName, document.Text);
        }
    }

    protected override void OnKeyDown(KeyEventArgs e) {
        if (e.KeyCode == Keys.F2) OpenDocument();
        if (e.KeyCode == Keys.F4) SaveDocument();
        base.OnKeyDown(e);
    }

    [STAThread]
    static void Main(string[] args) {
        Application.EnableVisualStyles();
        Application.Run(new Editor(args.Length == 0 ? "" : args[0]));
    }
}
