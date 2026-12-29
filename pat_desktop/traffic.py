# SPDX-License-Identifier: GPL-3.0-or-later
"""KE8VII local radiogram convenience layer. Never connects or posts mail."""
import json
import os
import re
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from urllib.request import build_opener, ProxyHandler, HTTPRedirectHandler
from datetime import datetime, timezone

REGIONS = {s: str(n) for n, states in enumerate((
    "CT MA ME NH RI VT","NJ NY","DC DE MD PA","FL GA NC SC VA VI",
    "AL AR LA MS OK TN TX","CA NV","AK ID MT OR WA AB BC","MI OH WV",
    "IL IN KY WI","IA KS MN MO ND NE SD MB SK","NB NS ON PQ","AZ CO NM UT WY"),1)
    for s in states.split()}
REGIONS.update(HI="HI", PR="PR")
TEMPLATE = "Radiogram & RRI Forms/Radiogram.txt"

def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def dbpath():
    return Path(os.environ.get("XDG_STATE_HOME", Path.home()/".local/state")) / "ke8vii-traffic" / "traffic.sqlite3"

class Store:
    def __init__(self, path=None):
        self.path = Path(path or dbpath())
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.path.parent.stat().st_mode & 0o077:
            raise PermissionError("Traffic state directory must be private (0700)")
        if self.path.is_symlink():
            raise ValueError("Refusing symlinked traffic database")
        fd = os.open(self.path, os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW, 0o600)
        os.close(fd)
        if self.path.stat().st_mode & 0o077:
            raise PermissionError("Traffic database must be private (0600)")
        with self.connect() as c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS reservations(number INTEGER PRIMARY KEY,created TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS messages(mid TEXT PRIMARY KEY,folder TEXT NOT NULL,
                subject TEXT NOT NULL,peer TEXT NOT NULL, msgdate TEXT NOT NULL,
                observed TEXT NOT NULL, delivery TEXT NOT NULL DEFAULT 'Unconfirmed',
                notes TEXT NOT NULL DEFAULT '');
            """)
    @contextmanager
    def connect(self):
        c = sqlite3.connect(self.path, timeout=10)
        try:
            with c:
                yield c
        finally:
            c.close()
    def settings(self):
        with self.connect() as c:
            d = dict(c.execute("SELECT key,value FROM settings"))
        return {"place":d.get("place","GRAND RAPIDS MI"), "signature":d.get("signature",""),
                "next":int(d.get("next","1"))}
    def configure(self, place, signature, next_number):
        place, signature = place.strip().upper(), signature.strip().upper()
        if not place or len(place)>25 or not re.fullmatch(r"[A-Z0-9 /-]+",place):
            raise ValueError("Place must be 1–25 plain radiogram characters")
        if len(signature)>40 or not re.fullmatch(r"[A-Z0-9 /-]*",signature):
            raise ValueError("Signature must be up to 40 plain radiogram characters")
        if not 1 <= next_number <= 999999:
            raise ValueError("Next number must be 1–999999")
        with self.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            old = c.execute("SELECT value FROM settings WHERE key='next'").fetchone()
            high = c.execute("SELECT COALESCE(MAX(number),0) FROM reservations").fetchone()[0]
            if next_number <= high or (old and next_number < int(old[0])):
                raise ValueError("Cannot move numbering backward or reuse a reserved number")
            c.executemany("INSERT OR REPLACE INTO settings VALUES(?,?)",
                          [("place",place),("signature",signature),("next",str(next_number))])
    def reserve(self, pat_number):
        with self.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            old = c.execute("SELECT value FROM settings WHERE key='next'").fetchone()
            high = c.execute("SELECT COALESCE(MAX(number),0) FROM reservations").fetchone()[0]
            n = max(1, int(pat_number), int(old[0]) if old else 1, high+1)
            if n > 999999: raise ValueError("Radiogram numbering exhausted")
            c.execute("INSERT INTO reservations VALUES(?,?)",(n,now()))
            c.execute("INSERT OR REPLACE INTO settings VALUES('next',?)",(str(n+1),))
        return n
    def observe(self, folders):
        with self.connect() as c:
            for folder, messages in folders.items():
                for m in messages:
                    subject=str(m.get("Subject",""))
                    mid=str(m.get("MID",""))
                    to=[str(a.get("Addr","")) for a in (m.get("To") or []) if isinstance(a,dict)]
                    fr=m.get("From") or {}
                    peer=str(fr.get("Addr","")) if folder in ("in","archive") else ", ".join(to)
                    if not mid or not (re.search(r"\b(QTC|SVC|RADIOGRAM)\b",subject,re.I)
                                       or any(a.upper().startswith("RRI-") for a in to)):
                        continue
                    c.execute("""INSERT INTO messages(mid,folder,subject,peer,msgdate,observed)
                        VALUES(?,?,?,?,?,?) ON CONFLICT(mid) DO UPDATE SET
                        folder=excluded.folder,subject=excluded.subject,peer=excluded.peer,
                        msgdate=excluded.msgdate,observed=excluded.observed""",
                        (mid,folder,subject,peer,str(m.get("Date","")),now()))
    def records(self):
        with self.connect() as c:
            return c.execute("SELECT mid,folder,subject,peer,msgdate,delivery,notes FROM messages ORDER BY msgdate DESC,mid").fetchall()
    def note(self, mid, delivery, notes):
        if delivery not in ("Unconfirmed","Delivered (reported)","Undeliverable (reported)","Service reply received"):
            raise ValueError("Invalid delivery status")
        with self.connect() as c:
            if c.execute("UPDATE messages SET delivery=?,notes=? WHERE mid=?",(delivery,notes[:2000],mid)).rowcount != 1:
                raise ValueError("Unknown message ID")

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        raise ValueError("Unexpected redirect from Pat")

def scan(base_url, store):
    """GET list only, no message bodies, no read/unread changes or connections."""
    u=urlsplit(base_url)
    if u.scheme!="http" or u.hostname!="127.0.0.1" or not u.port or u.username or u.password or u.path not in ("","/"):
        raise ValueError("Pat must be on its existing loopback listener")
    opener=build_opener(ProxyHandler({}),NoRedirect())
    data={}
    for folder in ("out","sent","in","archive"):
        with opener.open(base_url.rstrip("/")+"/api/mailbox/"+folder,timeout=3) as resp:
            raw=resp.read(8_000_001)
            if len(raw)>8_000_000: raise ValueError("Mailbox listing exceeds safety limit")
            rows=json.loads(raw)
            if not isinstance(rows,list) or any(not isinstance(x,dict) for x in rows):
                raise ValueError("Unexpected Pat mailbox response")
            data[folder]=rows
    store.observe(data)

OPEN_JS = r"""(() => {
  if(location.hostname !== '127.0.0.1' || !location.pathname.startsWith('/ui'))
    return 'Open the Pat mailbox first.';
  const composer=document.querySelector('#composer');
  if(!composer || composer.classList.contains('in') || composer.offsetWidth > 0)
    return 'Close or save the current composer first.';
  const starter=document.querySelector('a[data-target="#composer"]');
  const forms=[...document.querySelectorAll('.form-item button')].filter(b=>{
    const f=b.closest('.folder-container');
    const header=f && f.querySelector('.folder-toggle');
    return b.textContent.trim().toLowerCase()==='radiogram' &&
      header && header.textContent.trim().toLowerCase()==='radiogram & rri forms';
  });
  if(!starter || forms.length!==1) return 'Official Radiogram template not found. Reload the mailbox or use Template manually.';
  starter.click();
  setTimeout(()=>{
     if(composer.classList.contains('in') || composer.offsetWidth>0) forms[0].click();
  }, 400);
  return 'Opening official Radiogram template; nothing posted.';
})()"""

PROBE_JS = r"""(() => {
 const ids=['NumberVal','Priority','place','Callsign','State','Sig','Mailthisto','MessageTXT','check','Registration'];
 if(!ids.every(x=>document.getElementById(x))) return 'INVALID';
 if(document.getElementById('Callsign').value.trim().toUpperCase()!=='KE8VII') return 'INVALID';
 return String(document.getElementById('NumberVal').value || '0');
})()"""

FORM_JS = r"""((cfg)=>{
  const by=id=>document.getElementById(id);
  if(!['NumberVal','Priority','place','Callsign','State','Sig','Mailthisto','Registration'].every(by)) return 'Form changed; skipped defaults.';
  if(by('Callsign').value.trim().toUpperCase()!=='KE8VII') return 'Wrong station; skipped defaults.';
  if(window.__ke8viiTrafficEnhanced) return 'Already initialized.';
  window.__ke8viiTrafficEnhanced=true;
  by('NumberVal').value=String(cfg.number);
  by('NumberVal').readOnly=true;
  if(!by('place').value.trim()) by('place').value=cfg.place;
  if(!by('Sig').value.trim() && cfg.signature) by('Sig').value=cfg.signature;
  let autoValue='';
  function route(){
    const region=cfg.regions[by('State').value.trim().toUpperCase()];
    const current=by('Mailthisto').value;
    if(current && current!==autoValue) return; // preserve operator's manual choice
    if(!region) {
      if(autoValue && current===autoValue) {
        by('Mailthisto').value='';
        document.querySelectorAll('input[name="radiobutton"]').forEach(r=>r.checked=false);
        autoValue='';
      }
      return;
    }
    const radios=[...document.querySelectorAll('input[name="radiobutton"]')];
    const target=radios.find(r=>r.value.replace(/;$/,'')==='RRI-Region'+region);
    if(target){target.click();autoValue=by('Mailthisto').value;}
  }
  by('State').addEventListener('change',route);
  by('State').addEventListener('blur',route);
  route();
  const note=document.createElement('p');
  note.textContent='KE8VII: number reserved locally. Verify destination and check before Submit. Submit returns to Pat; Post queues traffic; Connect transmits it.';
  note.style.cssText='padding:8px;background:#edf6ff;color:#163650;border:1px solid #6699bb;font-weight:bold';
  by('Registration').prepend(note);
  return 'Radiogram defaults applied.';
})(CONFIG)"""

GUARD_JS = r"""(() => {
  const f=document.querySelector('#composer_form');
  if(!f || f.dataset.ke8viiGuard) return 'No change';
  f.dataset.ke8viiGuard='1';
  f.addEventListener('submit', e=>{
    const subject=document.querySelector('#msg_subject')?.value||'';
    const dest=document.querySelector('#msg_to')?.value||'';
    if(!/\b(QTC|SVC|RADIOGRAM)\b/i.test(subject) && !/RRI-/i.test(dest)) return;
    if(!window.confirm('Review complete? Posting places this radiogram in the Outbox. It can be transmitted by a subsequent Winlink session. Continue only when you authorize queuing this traffic.')) {
      e.preventDefault();e.stopImmediatePropagation();
    }
  },true);
  return 'Radiogram queue review enabled';
})()"""

def is_radiogram(uri):
    if not uri: return False
    u=urlsplit(uri)
    return (u.scheme=="http" and u.hostname=="127.0.0.1" and
            u.path=="/api/forms" and parse_qs(u.query).get("template")==[TEMPLATE])

# GTK integrations imported lazily so offline core tests require no GTK.
def _toast(win, text):
    from gi.repository import Adw
    win.toasts.add_toast(Adw.Toast(title=str(text),timeout=7))

def _eval(win,view,script,then=None):
    def done(v,result,*_):
        try:
            value=v.evaluate_javascript_finish(result)
            msg=value.to_string() if value else ""
            if then: then(msg)
        except Exception as exc:
            _toast(win,"Traffic helper: "+str(exc))
    view.evaluate_javascript(script,-1,None,None,None,done,None)

def new_radiogram(win):
    if win.backend.state!="running" or not win._is_local(win.webview.get_uri()):
        _toast(win,"Open the running Pat mailbox first.");return
    _eval(win,win.webview,OPEN_JS,lambda msg:_toast(win,msg))

def setup_main(win):
    from gi.repository import WebKit
    def loaded(view,event):
        if event==WebKit.LoadEvent.FINISHED and win._is_local(view.get_uri()):
            _eval(win,view,GUARD_JS)
    win.webview.connect("load-changed",loaded)

def setup_popup(win,popup):
    from gi.repository import WebKit
    allocated=None
    def loaded(view,event):
        nonlocal allocated
        if event!=WebKit.LoadEvent.FINISHED: return
        uri=view.get_uri()
        if not win._is_local(uri) or not is_radiogram(uri): return
        def ready(value):
            nonlocal allocated
            if not win._is_local(view.get_uri()) or not is_radiogram(view.get_uri()): return
            if not re.fullmatch(r"[0-9]{1,6}",value):
                _toast(win,"Radiogram number/identity not recognized; use original form.");return
            try:
                store=Store()
                cfg=store.settings()
                if allocated is None: allocated=store.reserve(int(value))
                cfg.update(number=allocated,regions=REGIONS)
                _eval(win,view,FORM_JS.replace("CONFIG",json.dumps(cfg)),lambda msg:_toast(win,msg))
            except Exception as exc: _toast(win,"Radiogram defaults not applied: "+str(exc))
        _eval(win,view,PROBE_JS,ready)
    popup.connect("load-changed",loaded)

def _dialog(win,title):
    from gi.repository import Gtk
    dlg=Gtk.Window(title=title,transient_for=win,modal=True,default_width=760,default_height=420)
    box=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=10,
                margin_top=16,margin_bottom=16,margin_start=16,margin_end=16)
    dlg.set_child(box)
    return dlg,box

def settings_dialog(win):
    from gi.repository import Gtk
    try: store=Store(); cfg=store.settings()
    except Exception as e: _toast(win,str(e));return
    dlg,box=_dialog(win,"KE8VII Traffic Settings")
    entries=[]
    for label,key in (("Place of origin","place"),("Signature (originator name; blank means enter each time)","signature"),("Next radiogram number (cannot decrease)","next")):
        box.append(Gtk.Label(label=label,xalign=0))
        entry=Gtk.Entry(text=str(cfg[key]));box.append(entry);entries.append(entry)
    box.append(Gtk.Label(label="Set the next number above any prior radiograms, including voice traffic.\nUnused reserved numbers are not recycled.",xalign=0,wrap=True))
    error=Gtk.Label(xalign=0,wrap=True);box.append(error)
    save=Gtk.Button(label="Save settings");box.append(save)
    def apply(*_):
        try:
            store.configure(entries[0].get_text(),entries[1].get_text(),int(entries[2].get_text()))
            dlg.close()
        except Exception as e: error.set_text(str(e))
    save.connect("clicked",apply);dlg.present()

def log_dialog(win):
    from gi.repository import Gtk,GLib
    import threading
    try: store=Store()
    except Exception as e: _toast(win,str(e));return
    dlg,box=_dialog(win,"KE8VII Traffic Log")
    status=Gtk.Label(xalign=0,wrap=True);box.append(status)
    view=Gtk.TextView(editable=False,monospace=True,wrap_mode=Gtk.WrapMode.WORD_CHAR)
    sc=Gtk.ScrolledWindow(vexpand=True);sc.set_child(view);box.append(sc)
    mid=Gtk.Entry(placeholder_text="Message ID from log");box.append(mid)
    delivery=Gtk.DropDown.new_from_strings(["Unconfirmed","Delivered (reported)","Undeliverable (reported)","Service reply received"]);box.append(delivery)
    note=Gtk.Entry(placeholder_text="Delivery/service evidence or notes");box.append(note)
    buttons=Gtk.Box(spacing=8);box.append(buttons)
    refresh=Gtk.Button(label="Refresh from Pat");buttons.append(refresh)
    save=Gtk.Button(label="Record delivery status");buttons.append(save)
    def display(msg="Local log. Pat Sent means transfer, not final delivery."):
        status.set_text(msg)
        lines=[]
        for i,f,s,p,d,ds,n in store.records():
            lines.append(f"{i} | {f.upper()} | {d}\n{s}\n{p}\n{ds} | {n}\n")
        view.get_buffer().set_text("\n".join(lines) or "No matching traffic observed yet.")
        refresh.set_sensitive(True);return False
    def sync(*_):
        if win.backend.state!="running": display("Pat not running; showing saved records.");return
        url=win.backend.base_url
        refresh.set_sensitive(False);status.set_text("Reading local mailbox metadata…")
        def work():
            try: scan(url,store); msg="Updated from Pat. Delivery requires separate confirmation."
            except Exception as e: msg="Refresh failed; saved log retained: "+str(e)
            GLib.idle_add(display,msg)
        threading.Thread(target=work,daemon=True).start()
    def record(*_):
        try:
            store.note(mid.get_text().strip(),delivery.get_selected_item().get_string(),note.get_text())
            display("Delivery evidence saved.")
        except Exception as e: status.set_text(str(e))
    refresh.connect("clicked",sync);save.connect("clicked",record)
    display();dlg.present();sync()
