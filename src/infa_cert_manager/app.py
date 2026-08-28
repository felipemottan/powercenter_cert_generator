from __future__ import annotations

import ctypes
import queue
import os
import shutil
import sys
import threading
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from . import __version__
from .generator import CertificateGenerator
from .models import GenerationRequest, RequestValidationError


APP_TITLE = "Gerador de Certificados do Informatica PowerCenter"
OPENSSL_DOWNLOAD_URL = "https://slproweb.com/products/Win32OpenSSL.html"
JAVA_DOWNLOAD_URL = "https://www.java.com/pt-BR/download/"


def _resource_path(relative_path: str) -> Path:
    if hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS) / "infa_cert_manager" / relative_path
    return Path(__file__).resolve().parent / relative_path


def _work_area(window: tk.Tk) -> tuple[int, int, int, int]:
    """Retorna a área útil em unidades lógicas do Tk, sem a barra de tarefas."""
    if sys.platform == "win32":
        class Rect(ctypes.Structure):
            _fields_ = (
                ("left", ctypes.c_long),
                ("top", ctypes.c_long),
                ("right", ctypes.c_long),
                ("bottom", ctypes.c_long),
            )

        rectangle = Rect()
        if ctypes.windll.user32.SystemParametersInfoW(0x0030, 0, ctypes.byref(rectangle), 0):
            physical_width = ctypes.windll.user32.GetSystemMetrics(0)
            physical_height = ctypes.windll.user32.GetSystemMetrics(1)
            scale_x = physical_width / max(1, window.winfo_screenwidth())
            scale_y = physical_height / max(1, window.winfo_screenheight())
            return (
                round(rectangle.left / scale_x),
                round(rectangle.top / scale_y),
                round(rectangle.right / scale_x),
                round(rectangle.bottom / scale_y),
            )
    return 0, 0, window.winfo_screenwidth(), window.winfo_screenheight()


def _normalize_path(value: str) -> str:
    return os.path.normpath(value) if value else ""


def _find_tool(name: str) -> str:
    found = shutil.which(name)
    if found:
        return _normalize_path(found)
    candidates = {
        "openssl.exe": (
            Path(r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe"),
            Path(r"C:\Program Files\OpenSSL\bin\openssl.exe"),
        ),
        "keytool.exe": tuple(Path(r"C:\Program Files\Java").glob(r"**\bin\keytool.exe")),
    }
    for candidate in candidates.get(name, ()):
        if candidate.is_file():
            return _normalize_path(str(candidate))
    return ""


class CertificateApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(APP_TITLE)
        work_left, work_top, work_right, work_bottom = _work_area(self)
        work_width = work_right - work_left
        work_height = work_bottom - work_top
        default_width = max(860, min(980, work_width - 20))
        default_height = max(680, min(920, work_height - 80))
        default_x = work_left + max(0, (work_width - default_width) // 2)
        default_y = work_top + 10
        self.geometry(f"{default_width}x{default_height}+{default_x}+{default_y}")
        self.minsize(640, 480)
        self._events: queue.Queue[tuple[str, object]] = queue.Queue()
        self._password_entries: list[ttk.Entry] = []
        self._build_variables()
        self._build_menu()
        self._build_ui()
        self.after(100, self._poll_events)

    def _build_variables(self) -> None:
        self.openssl_var = tk.StringVar(value=_find_tool("openssl.exe"))
        self.keytool_var = tk.StringVar(value=_find_tool("keytool.exe"))
        self.pfx_var = tk.StringVar()
        self.ca_directory_var = tk.StringVar()
        self.cacerts_var = tk.StringVar()
        self.output_var = tk.StringVar()
        self.pfx_password_var = tk.StringVar()
        self.keystore_password_var = tk.StringVar()
        self.keystore_confirm_var = tk.StringVar()
        self.truststore_password_var = tk.StringVar()
        self.truststore_confirm_var = tk.StringVar()
        self.cacerts_password_var = tk.StringVar(value="changeit")
        self.clean_keystore_pem_var = tk.BooleanVar(value=True)
        self.skip_keystore_var = tk.BooleanVar(value=False)
        self.show_passwords_var = tk.BooleanVar(value=False)
        self.status_var = tk.StringVar(value="Preencha os campos e valide a configuração.")

    def _build_menu(self) -> None:
        menu = tk.Menu(self)
        download_menu = tk.Menu(menu, tearoff=False)
        download_menu.add_command(label="OpenSSL", command=lambda: self._open_url(OPENSSL_DOWNLOAD_URL))
        download_menu.add_command(label="Java", command=lambda: self._open_url(JAVA_DOWNLOAD_URL))
        menu.add_cascade(label="Download", menu=download_menu)
        menu.add_command(label="Ajuda", command=self._show_help)
        menu.add_command(label="Sobre…", command=self._show_about)
        self.configure(menu=menu)

    def _build_ui(self) -> None:
        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)
        viewport = ttk.Frame(self)
        viewport.grid(row=0, column=0, sticky="nsew")
        viewport.columnconfigure(0, weight=1)
        viewport.rowconfigure(0, weight=1)
        self.content_canvas = tk.Canvas(viewport, highlightthickness=0, borderwidth=0)
        self.vertical_scrollbar = ttk.Scrollbar(viewport, orient="vertical", command=self.content_canvas.yview)
        self.horizontal_scrollbar = ttk.Scrollbar(viewport, orient="horizontal", command=self.content_canvas.xview)
        self.content_canvas.configure(
            yscrollcommand=self.vertical_scrollbar.set,
            xscrollcommand=self.horizontal_scrollbar.set,
        )
        self.content_canvas.grid(row=0, column=0, sticky="nsew")
        self.vertical_scrollbar.grid(row=0, column=1, sticky="ns")
        self.horizontal_scrollbar.grid(row=1, column=0, sticky="ew")

        container = ttk.Frame(self.content_canvas, padding=16)
        self.content_container = container
        self.content_window = self.content_canvas.create_window((0, 0), window=container, anchor="nw")
        container.bind("<Configure>", self._update_content_scroll_region)
        self.content_canvas.bind("<Configure>", self._update_content_scroll_region)
        self.bind("<MouseWheel>", self._scroll_content_with_mouse)
        container.columnconfigure(0, weight=1)
        container.rowconfigure(5, weight=1)

        ttk.Label(container, text=APP_TITLE, font=("Segoe UI", 16, "bold")).grid(row=0, column=0, sticky="w")
        ttk.Label(
            container,
            text="Gera keystores, truststores e uma cópia atualizada do cacerts sem alterar os arquivos de origem.",
        ).grid(row=1, column=0, sticky="w", pady=(2, 12))

        paths = ttk.LabelFrame(container, text="Ferramentas e arquivos", padding=12)
        paths.grid(row=2, column=0, sticky="ew")
        paths.columnconfigure(1, weight=1)
        self._path_row(paths, 0, "OpenSSL", self.openssl_var, self._browse_openssl)
        self._path_row(paths, 1, "Keytool", self.keytool_var, self._browse_keytool)
        self.pfx_path_entry, self.pfx_browse_button = self._path_row(
            paths, 2, "Arquivo PFX", self.pfx_var, self._browse_pfx
        )
        ttk.Checkbutton(
            paths,
            text="Não gerar o repositório da chave privada do servidor do PowerCenter (infa_keystore).",
            variable=self.skip_keystore_var,
            command=self._toggle_keystore_generation,
        ).grid(row=3, column=0, columnspan=3, sticky="w", pady=(4, 6))
        self._path_row(paths, 4, "Pasta de certificados CA", self.ca_directory_var, self._browse_ca_directory)
        self._path_row(paths, 5, "Arquivo cacerts original", self.cacerts_var, self._browse_cacerts)
        self._path_row(paths, 6, "Pasta de saída", self.output_var, self._browse_output)

        passwords = ttk.LabelFrame(container, text="Senhas", padding=12)
        passwords.grid(row=3, column=0, sticky="ew", pady=(12, 0))
        passwords.columnconfigure(1, weight=1)
        passwords.columnconfigure(3, weight=1)
        self.pfx_password_label, self.pfx_password_entry = self._password_row(
            passwords, 0, 0, "Senha do PFX", self.pfx_password_var
        )
        self._password_row(passwords, 0, 2, "Senha do cacerts", self.cacerts_password_var)
        self.keystore_password_label, self.keystore_password_entry = self._password_row(
            passwords, 1, 0, "Senha do keystore", self.keystore_password_var
        )
        self.keystore_confirm_label, self.keystore_confirm_entry = self._password_row(
            passwords, 1, 2, "Confirmar keystore", self.keystore_confirm_var
        )
        self._password_row(passwords, 2, 0, "Senha do truststore", self.truststore_password_var)
        self._password_row(passwords, 2, 2, "Confirmar truststore", self.truststore_confirm_var)
        ttk.Checkbutton(
            passwords,
            text="Mostrar senhas",
            variable=self.show_passwords_var,
            command=self._toggle_passwords,
        ).grid(row=3, column=0, columnspan=4, sticky="w", pady=(8, 0))
        ttk.Label(
            passwords,
            text='A senha do cacerts começa com o padrão "changeit", mas pode ser editada.',
            foreground="#555555",
        ).grid(row=4, column=0, columnspan=4, sticky="w", pady=(4, 0))

        options = ttk.LabelFrame(container, text="Compatibilidade", padding=10)
        options.grid(row=4, column=0, sticky="ew", pady=(12, 0))
        self.clean_keystore_checkbutton = ttk.Checkbutton(
            options,
            text="Remover atributos auxiliares do infa_keystore.pem (recomendado para PowerCenter)",
            variable=self.clean_keystore_pem_var,
        )
        self.clean_keystore_checkbutton.grid(row=0, column=0, sticky="w")
        ttk.Label(
            options,
            text="Preserva apenas os blocos BEGIN/END da chave privada e dos certificados.",
            foreground="#555555",
        ).grid(row=1, column=0, sticky="w", pady=(3, 0))

        log_frame = ttk.LabelFrame(container, text="Andamento", padding=10)
        log_frame.grid(row=5, column=0, sticky="nsew", pady=(12, 0))
        log_frame.columnconfigure(0, weight=1)
        log_frame.rowconfigure(0, weight=1)
        self.log_text = tk.Text(log_frame, height=12, wrap="word", state="disabled", font=("Consolas", 9))
        scrollbar = ttk.Scrollbar(log_frame, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=scrollbar.set)
        self.log_text.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")

        footer = ttk.Frame(container)
        footer.grid(row=6, column=0, sticky="ew", pady=(12, 0))
        footer.columnconfigure(0, weight=1)
        ttk.Label(footer, textvariable=self.status_var).grid(row=0, column=0, sticky="w")
        self.progress = ttk.Progressbar(footer, mode="indeterminate", length=160)
        self.progress.grid(row=0, column=1, padx=10)
        self.validate_button = ttk.Button(footer, text="Validar", command=self._validate)
        self.validate_button.grid(row=0, column=2, padx=(0, 8))
        self.generate_button = ttk.Button(footer, text="Gerar arquivos", command=self._generate)
        self.generate_button.grid(row=0, column=3)

    def _update_content_scroll_region(self, _event=None) -> None:
        requested_width = self.content_container.winfo_reqwidth()
        requested_height = self.content_container.winfo_reqheight()
        viewport_width = self.content_canvas.winfo_width()
        viewport_height = self.content_canvas.winfo_height()
        if requested_width > viewport_width:
            self.horizontal_scrollbar.grid()
        else:
            self.horizontal_scrollbar.grid_remove()
        if requested_height > viewport_height:
            self.vertical_scrollbar.grid()
        else:
            self.vertical_scrollbar.grid_remove()
        self.content_canvas.itemconfigure(self.content_window, width=max(requested_width, viewport_width))
        self.content_canvas.configure(scrollregion=self.content_canvas.bbox("all"))

    def _scroll_content_with_mouse(self, event) -> str | None:
        if event.widget is self.log_text:
            return None
        direction = -1 if event.delta > 0 else 1
        if event.state & 0x0001:
            self.content_canvas.xview_scroll(direction, "units")
        else:
            self.content_canvas.yview_scroll(direction, "units")
        return "break"

    def _path_row(
        self, parent: ttk.Frame, row: int, label: str, variable: tk.StringVar, command
    ) -> tuple[ttk.Entry, ttk.Button]:
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", padx=(0, 10), pady=4)
        entry = ttk.Entry(parent, textvariable=variable)
        entry.grid(row=row, column=1, sticky="ew", pady=4)
        button = ttk.Button(parent, text="Procurar…", command=command)
        button.grid(row=row, column=2, padx=(8, 0), pady=4)
        return entry, button

    def _password_row(
        self,
        parent: ttk.Frame,
        row: int,
        column: int,
        label: str,
        variable: tk.StringVar,
    ) -> tuple[ttk.Label, ttk.Entry]:
        label_widget = ttk.Label(parent, text=label)
        label_widget.grid(row=row, column=column, sticky="w", padx=(0, 8), pady=4)
        entry = ttk.Entry(parent, textvariable=variable, show="•")
        entry.grid(row=row, column=column + 1, sticky="ew", padx=(0, 14), pady=4)
        self._password_entries.append(entry)
        return label_widget, entry

    def _toggle_keystore_generation(self) -> None:
        state = "disabled" if self.skip_keystore_var.get() else "normal"
        for widget in (
            self.pfx_path_entry,
            self.pfx_browse_button,
            self.pfx_password_label,
            self.pfx_password_entry,
            self.keystore_password_label,
            self.keystore_password_entry,
            self.keystore_confirm_label,
            self.keystore_confirm_entry,
            self.clean_keystore_checkbutton,
        ):
            widget.configure(state=state)

    def _toggle_passwords(self) -> None:
        show = "" if self.show_passwords_var.get() else "•"
        for entry in self._password_entries:
            entry.configure(show=show)

    def _browse_openssl(self) -> None:
        self._browse_executable(self.openssl_var, "Selecione openssl.exe", "openssl.exe")

    def _browse_keytool(self) -> None:
        self._browse_executable(self.keytool_var, "Selecione keytool.exe", "keytool.exe")

    def _browse_executable(self, variable: tk.StringVar, title: str, default_name: str) -> None:
        selected = filedialog.askopenfilename(title=title, filetypes=[("Executável", "*.exe"), ("Todos", "*.*")], initialfile=default_name)
        if selected:
            variable.set(_normalize_path(selected))

    def _browse_pfx(self) -> None:
        selected = filedialog.askopenfilename(title="Selecione o PFX", filetypes=[("PKCS#12", "*.pfx *.p12"), ("Todos", "*.*")])
        if selected:
            self.pfx_var.set(_normalize_path(selected))

    def _browse_ca_directory(self) -> None:
        selected = filedialog.askdirectory(title="Selecione a pasta de certificados CA")
        if selected:
            self.ca_directory_var.set(_normalize_path(selected))

    def _browse_cacerts(self) -> None:
        selected = filedialog.askopenfilename(title="Selecione o cacerts", filetypes=[("cacerts/JKS", "cacerts *.jks"), ("Todos", "*.*")])
        if selected:
            self.cacerts_var.set(_normalize_path(selected))

    def _browse_output(self) -> None:
        selected = filedialog.askdirectory(title="Selecione a pasta de saída", mustexist=False)
        if selected:
            self.output_var.set(_normalize_path(selected))

    def _open_url(self, url: str) -> None:
        try:
            if not webbrowser.open_new_tab(url):
                raise RuntimeError("O Windows não informou um navegador disponível.")
        except Exception as exc:
            messagebox.showerror("Não foi possível abrir o navegador", str(exc), parent=self)

    def _show_help(self) -> None:
        window = tk.Toplevel(self)
        window.title("Ajuda — Gerador de Certificados")
        window.geometry("760x620")
        window.minsize(600, 440)
        window.transient(self)
        frame = ttk.Frame(window, padding=16)
        frame.pack(fill="both", expand=True)
        text = tk.Text(frame, wrap="word", padx=14, pady=12, font=("Segoe UI", 10), relief="flat")
        scrollbar = ttk.Scrollbar(frame, orient="vertical", command=text.yview)
        text.configure(yscrollcommand=scrollbar.set)
        text.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        text.tag_configure("title", font=("Segoe UI", 16, "bold"), spacing3=12)
        text.tag_configure("heading", font=("Segoe UI", 11, "bold"), spacing1=12, spacing3=4)
        text.tag_configure("body", spacing3=5, lmargin2=10)
        content = _resource_path("assets/help_pt_BR.txt").read_text(encoding="utf-8")
        for line in content.splitlines():
            if line.startswith("# "):
                text.insert("end", line[2:] + "\n", "title")
            elif line.startswith("## "):
                text.insert("end", line[3:] + "\n", "heading")
            else:
                text.insert("end", line + "\n", "body")
        text.configure(state="disabled")

    def _load_about_image(self) -> tk.PhotoImage:
        image = tk.PhotoImage(file=_resource_path("assets/Red_Velvet_Cake.png"))
        factor = max(1, (image.width() + 319) // 320)
        return image.subsample(factor, factor)

    def _center_child_window(self, window: tk.Toplevel) -> None:
        window.update_idletasks()
        work_left, work_top, work_right, work_bottom = _work_area(self)
        if window.state() == "withdrawn":
            width = window.winfo_reqwidth()
            height = window.winfo_reqheight()
            x = self.winfo_rootx() + (self.winfo_width() - width) // 2
            y = self.winfo_rooty() + (self.winfo_height() - height) // 2
            x = max(work_left, min(x, work_right - width))
            y = max(work_top, min(y, work_bottom - height))
            window.geometry(f"{width}x{height}+{x}+{y}")
            return

        parent_border = max(0, self.winfo_rootx() - self.winfo_x())
        parent_title = max(0, self.winfo_rooty() - self.winfo_y())
        child_border = max(0, window.winfo_rootx() - window.winfo_x())
        child_title = max(0, window.winfo_rooty() - window.winfo_y())
        parent_outer_width = self.winfo_width() + 2 * parent_border
        parent_outer_height = self.winfo_height() + parent_title + parent_border
        child_outer_width = window.winfo_width() + 2 * child_border
        child_outer_height = window.winfo_height() + child_title + child_border
        x = self.winfo_x() + (parent_outer_width - child_outer_width) // 2
        y = self.winfo_y() + (parent_outer_height - child_outer_height) // 2
        x = max(work_left, min(x, work_right - child_outer_width))
        y = max(work_top, min(y, work_bottom - child_outer_height))
        window.geometry(f"+{x}+{y}")

    def _show_about(self) -> None:
        window = tk.Toplevel(self)
        window.withdraw()
        window.title("Sobre o Gerador de Certificados")
        window.resizable(False, False)
        window.transient(self)
        frame = ttk.Frame(window, padding=20)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text=APP_TITLE, font=("Segoe UI", 14, "bold")).pack()
        ttk.Label(frame, text=f"Versão {__version__}", foreground="#555555").pack(pady=(2, 10))
        image = self._load_about_image()
        image_label = ttk.Label(frame, image=image)
        image_label.pack()
        window.cake_image = image
        ttk.Label(
            frame,
            text=(
                "Aplicação para gerar e atualizar os repositórios de certificados usados pelo "
                "Informatica PowerCenter, incluindo keystore, truststore e cacerts."
            ),
            wraplength=470,
            justify="center",
        ).pack(pady=(14, 8))
        ttk.Label(frame, text="Dúvidas: equipe_dw@fazenda.sp.gov.br").pack(pady=(0, 4))
        ttk.Label(frame, text="Bolo — uma tradição interna da equipe.", foreground="#666666").pack()
        self._center_child_window(window)
        window.deiconify()
        window.update_idletasks()
        self._center_child_window(window)
        window.lift()

    def _request(self) -> GenerationRequest:
        if not self.skip_keystore_var.get() and self.keystore_password_var.get() != self.keystore_confirm_var.get():
            raise RequestValidationError(["A confirmação da senha do keystore não confere."])
        if self.truststore_password_var.get() != self.truststore_confirm_var.get():
            raise RequestValidationError(["A confirmação da senha do truststore não confere."])
        return GenerationRequest(
            openssl_exe=Path(_normalize_path(self.openssl_var.get().strip())),
            keytool_exe=Path(_normalize_path(self.keytool_var.get().strip())),
            pfx_file=Path(_normalize_path(self.pfx_var.get().strip())),
            ca_directory=Path(_normalize_path(self.ca_directory_var.get().strip())),
            cacerts_file=Path(_normalize_path(self.cacerts_var.get().strip())),
            output_directory=Path(_normalize_path(self.output_var.get().strip())),
            pfx_password=self.pfx_password_var.get(),
            keystore_password=self.keystore_password_var.get(),
            truststore_password=self.truststore_password_var.get(),
            cacerts_password=self.cacerts_password_var.get(),
            clean_keystore_pem=self.clean_keystore_pem_var.get(),
            skip_keystore=self.skip_keystore_var.get(),
        )

    def _validate(self) -> None:
        try:
            request = self._request()
            request.validate()
        except RequestValidationError as exc:
            messagebox.showerror("Configuração inválida", "\n\n".join(exc.errors), parent=self)
            return
        self._run_worker("validate", request)

    def _generate(self) -> None:
        try:
            request = self._request()
            request.validate()
        except RequestValidationError as exc:
            messagebox.showerror("Configuração inválida", "\n\n".join(exc.errors), parent=self)
            return
        self._run_worker("generate", request)

    def _run_worker(self, action: str, request: GenerationRequest) -> None:
        self._set_busy(True)
        self._clear_log()
        self.status_var.set("Validando ferramentas…" if action == "validate" else "Gerando arquivos…")

        def work() -> None:
            generator = CertificateGenerator(lambda message: self._events.put(("log", message)))
            try:
                if action == "validate":
                    versions = generator.validate_configuration(request)
                    self._events.put(("validated", versions))
                else:
                    outputs = generator.generate(request)
                    self._events.put(("generated", outputs))
            except Exception as exc:  # A thread encaminha a exceção para a interface principal.
                self._events.put(("error", exc))

        threading.Thread(target=work, name="certificate-generator", daemon=True).start()

    def _poll_events(self) -> None:
        try:
            while True:
                event, payload = self._events.get_nowait()
                if event == "log":
                    self._append_log(str(payload))
                elif event == "validated":
                    self._set_busy(False)
                    self.status_var.set("Configuração e ferramentas validadas.")
                    message = (
                        "Keytool e arquivos de confiança validados corretamente."
                        if payload[0] == ""
                        else "OpenSSL e keytool responderam corretamente."
                    )
                    messagebox.showinfo("Validação concluída", message, parent=self)
                elif event == "generated":
                    self._set_busy(False)
                    self.status_var.set("Geração concluída com sucesso.")
                    paths = "\n".join(str(path) for path in payload)
                    messagebox.showinfo("Arquivos gerados", f"Arquivos publicados com sucesso:\n\n{paths}", parent=self)
                elif event == "error":
                    self._set_busy(False)
                    self.status_var.set("A operação falhou; nenhum resultado parcial foi publicado.")
                    self._append_log(f"ERRO: {payload}")
                    messagebox.showerror("Falha", str(payload), parent=self)
        except queue.Empty:
            pass
        self.after(100, self._poll_events)

    def _set_busy(self, busy: bool) -> None:
        state = "disabled" if busy else "normal"
        self.validate_button.configure(state=state)
        self.generate_button.configure(state=state)
        if busy:
            self.progress.start(12)
        else:
            self.progress.stop()

    def _append_log(self, message: str) -> None:
        self.log_text.configure(state="normal")
        self.log_text.insert("end", message.rstrip() + "\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _clear_log(self) -> None:
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")


def main() -> None:
    app = CertificateApp()
    if "--smoke-test" in sys.argv:
        app.withdraw()
        if not _resource_path("assets/help_pt_BR.txt").is_file():
            raise RuntimeError("Arquivo de ajuda não encontrado no pacote.")
        app._load_about_image()
        app.update_idletasks()
        app.destroy()
        return
    app.mainloop()
