import os

from groundguard.cleaner import clean_finding
from groundguard.scanner import KIND_DROPPER, KIND_PAIR, SIZE_MIN, scan

VIRUS = b"MZ" + b"V" * 534014          # 534016 bytes, como el infector real
ALWAYS_HIDDEN = lambda p: True
NEVER_HIDDEN = lambda p: False


def make_pair(folder, name, original_bytes=b"MZ-original-app"):
    fake = folder / f"{name}.exe"
    orig = folder / f"g{name}.exe"
    fake.write_bytes(VIRUS)
    orig.write_bytes(original_bytes)
    return fake, orig


def test_detects_and_restores_pair(tmp_path):
    fake, orig = make_pair(tmp_path, "Explorer")
    q = tmp_path / "quar"

    findings = scan([str(tmp_path)], is_hidden=ALWAYS_HIDDEN)
    assert len(findings) == 1 and findings[0].kind == KIND_PAIR

    res = clean_finding(findings[0], qdir=str(q))
    assert res.ok
    assert fake.read_bytes() == b"MZ-original-app"      # original restaurado
    assert not orig.exists()                            # g<x>.exe ya no existe
    assert len(list(q.glob("*.quar"))) == 1             # virus en cuarentena
    assert scan([str(tmp_path)], is_hidden=ALWAYS_HIDDEN) == []


def test_identical_copies_raise_confidence(tmp_path):
    make_pair(tmp_path, "a")
    make_pair(tmp_path, "b")
    findings = scan([str(tmp_path)], is_hidden=ALWAYS_HIDDEN)
    assert {f.confidence for f in findings} == {"alta"}


def test_known_hash_is_high_confidence(tmp_path):
    from groundguard.scanner import sha256_file
    fake, _ = make_pair(tmp_path, "solo")
    f = scan([str(tmp_path)], known_hashes=[sha256_file(str(fake))], is_hidden=ALWAYS_HIDDEN)
    assert f[0].confidence == "alta"


def test_no_false_positive_visible_g_file(tmp_path):
    make_pair(tmp_path, "app")
    assert scan([str(tmp_path)], is_hidden=NEVER_HIDDEN) == []


def test_no_false_positive_wrong_size(tmp_path):
    (tmp_path / "app.exe").write_bytes(b"x" * 1000)
    (tmp_path / "gapp.exe").write_bytes(b"y" * 1000)
    assert scan([str(tmp_path)], is_hidden=ALWAYS_HIDDEN) == []


def test_no_false_positive_g_without_sibling(tmp_path):
    (tmp_path / "gpresult.exe").write_bytes(b"x" * (SIZE_MIN + 10))
    assert scan([str(tmp_path)], is_hidden=ALWAYS_HIDDEN) == []


def test_detects_dropper(tmp_path):
    sub = tmp_path / "Roaming"
    sub.mkdir()
    (sub / "Ground.exe").write_bytes(VIRUS)
    f = scan([str(tmp_path)], is_hidden=NEVER_HIDDEN)
    assert len(f) == 1 and f[0].kind == KIND_DROPPER
    assert clean_finding(f[0], qdir=str(tmp_path / "q")).ok
    assert not (sub / "Ground.exe").exists()


def test_rollback_when_restore_fails(tmp_path, monkeypatch):
    fake, orig = make_pair(tmp_path, "x")
    f = scan([str(tmp_path)], is_hidden=ALWAYS_HIDDEN)[0]

    def boom(*a, **k):
        raise OSError("bloqueado")
    monkeypatch.setattr(os, "replace", boom)

    res = clean_finding(f, qdir=str(tmp_path / "q"))
    assert not res.ok
    assert fake.exists() and orig.exists()               # nada se perdio


def test_quarantine_list_restore_delete(tmp_path):
    from groundguard.cleaner import delete_quarantine, list_quarantine, restore_quarantine
    fake, orig = make_pair(tmp_path, "z")
    q = str(tmp_path / "q")
    clean_finding(scan([str(tmp_path)], is_hidden=ALWAYS_HIDDEN)[0], qdir=q)

    entries = list_quarantine(q)
    assert len(entries) == 1 and entries[0].original_path == str(fake)

    assert not restore_quarantine(entries[0]).ok          # el destino ya existe: no sobrescribe
    fake.unlink()
    assert restore_quarantine(entries[0]).ok
    assert fake.read_bytes() == VIRUS
    assert list_quarantine(q) == []



def test_empty_quarantine(tmp_path):
    from groundguard.cleaner import empty_quarantine, list_quarantine
    q = str(tmp_path / "q")
    make_pair(tmp_path, "a")
    make_pair(tmp_path, "b")
    for f in scan([str(tmp_path)], is_hidden=ALWAYS_HIDDEN):
        clean_finding(f, qdir=q)
    assert len(list_quarantine(q)) == 2
    assert empty_quarantine(q) == 2
    assert list_quarantine(q) == [] and os.listdir(q) == []


YES = lambda p: True


def test_orphan_detected_and_recovered(tmp_path):
    g = tmp_path / "gAppReal.exe"
    g.write_bytes(b"MZ" + b"a" * 5000)
    f = scan([str(tmp_path)], is_hidden=YES, is_hidden_system=YES)
    assert len(f) == 1 and f[0].kind == "original_oculto" and f[0].confidence == "baja"
    assert clean_finding(f[0]).ok
    assert (tmp_path / "AppReal.exe").exists() and not g.exists()


def test_orphan_not_flagged_if_not_pe_or_not_hidden(tmp_path):
    (tmp_path / "gNotes.exe").write_bytes(b"texto plano")
    assert scan([str(tmp_path)], is_hidden=YES, is_hidden_system=YES) == []
    (tmp_path / "gReal.exe").write_bytes(b"MZ" + b"a" * 100)
    assert scan([str(tmp_path)], is_hidden=YES, is_hidden_system=lambda p: False) == []


def test_orphan_never_overwrites(tmp_path):
    (tmp_path / "gX.exe").write_bytes(b"MZ-orig")
    f = scan([str(tmp_path)], is_hidden=YES, is_hidden_system=YES)[0]
    (tmp_path / "X.exe").write_bytes(b"MZ-otro")          # aparece despues del escaneo
    assert not clean_finding(f).ok
    assert (tmp_path / "X.exe").read_bytes() == b"MZ-otro"


def test_reinfection_chain_restores_true_original(tmp_path):
    # X.exe = virus, gX.exe = virus (reinfeccion), ggX.exe = original real
    (tmp_path / "X.exe").write_bytes(VIRUS)
    (tmp_path / "gX.exe").write_bytes(VIRUS)
    (tmp_path / "ggX.exe").write_bytes(b"MZ-original-real")
    q = str(tmp_path / "q")

    f = scan([str(tmp_path)], is_hidden=YES)
    assert len(f) == 1                                   # una sola amenaza, no dos
    assert f[0].original_path.endswith("ggX.exe") and len(f[0].extra_fakes) == 1

    assert clean_finding(f[0], qdir=q).ok
    assert (tmp_path / "X.exe").read_bytes() == b"MZ-original-real"
    assert not (tmp_path / "gX.exe").exists() and not (tmp_path / "ggX.exe").exists()
    assert len(list(__import__("glob").glob(q + "/*.quar"))) == 2
    assert scan([str(tmp_path)], is_hidden=YES) == []    # nada pendiente en la 2da pasada


def test_pair_found_even_if_g_was_unhidden(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir(); b.mkdir()
    make_pair(a, "app1")
    make_pair(b, "app2")
    hidden_only_a = lambda p: os.path.dirname(p).endswith("a")   # en b el usuario des-oculto la g
    f = scan([str(tmp_path)], is_hidden=hidden_only_a)
    assert len(f) == 2 and {x.confidence for x in f} == {"alta"}


def test_unhidden_pair_alone_is_not_flagged(tmp_path):
    make_pair(tmp_path, "solo")
    assert scan([str(tmp_path)], is_hidden=NEVER_HIDDEN) == []


def test_unhidden_pair_flagged_with_known_hash(tmp_path):
    from groundguard.scanner import sha256_file
    fake, _ = make_pair(tmp_path, "solo")
    f = scan([str(tmp_path)], known_hashes=[sha256_file(str(fake))], is_hidden=NEVER_HIDDEN)
    assert len(f) == 1 and f[0].confidence == "alta"


def test_permission_error_is_retried_with_ownership(tmp_path, monkeypatch):
    import groundguard.cleaner as cl
    fake, orig = make_pair(tmp_path, "prot")
    f = scan([str(tmp_path)], is_hidden=YES)[0]

    taken = []
    monkeypatch.setattr(cl, "take_ownership", lambda p: taken.append(p) or True)
    real_replace = os.replace
    calls = {"n": 0}

    def flaky(src, dst):
        calls["n"] += 1
        if calls["n"] <= 2:                       # falla 2 veces (ACL), luego "ya hay permiso"
            raise PermissionError("acceso denegado")
        return real_replace(src, dst)
    monkeypatch.setattr(os, "replace", flaky)

    assert cl.clean_finding(f, qdir=str(tmp_path / "q")).ok
    assert str(orig) in taken                     # se pidio posesion del archivo protegido
    assert fake.read_bytes() == b"MZ-original-app"


def test_falls_back_to_reboot_schedule(tmp_path, monkeypatch):
    import groundguard.cleaner as cl
    fake, orig = make_pair(tmp_path, "lock")
    f = scan([str(tmp_path)], is_hidden=YES)[0]

    def denied(src, dst):
        raise PermissionError("bloqueado")
    monkeypatch.setattr(os, "replace", denied)
    monkeypatch.setattr(cl, "take_ownership", lambda p: True)
    scheduled = {}
    monkeypatch.setattr(cl, "schedule_restore_on_reboot",
                        lambda fakes, o, t: scheduled.update(fakes=fakes, o=o, t=t) or True)

    res = cl.clean_finding(f, qdir=str(tmp_path / "q"))
    assert res.ok and "reiniciar" in res.message
    assert scheduled["t"] == str(fake) and scheduled["o"] == str(orig)
    assert fake.exists() and orig.exists()        # nada se pierde mientras tanto
