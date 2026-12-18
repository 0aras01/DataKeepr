# Handoff — odwrócenie etykiet KEEP dla plików systemowych

Stan: **ZAIMPLEMENTOWANE** (sesja 2026-12-16, czeka na commit/PR).

## Cel

Zgłoszony błąd krytyczny: pliki rozpoznane jako systemowe/odtwarzalne (możliwe do
ponownego pobrania z internetu) dostają etykietę KEEP. Ma być odwrotnie — KEEP
tylko dla prywatnych, unikalnych plików użytkownika. Wszystko, co da się pobrać
z internetu, jest niepotrzebne.

## Wyjątki ustalone z właścicielem (kolejne polecenie użytkownika)

1. **Bardzo stare pliki** — traktować uważniej (nie skreślać pochopnie; wiek
   jako sygnał wartości, np. unikalne materiały sprzed ery internetu).
2. **Folder Pobrane/Downloads** — może zawierać rzeczy warte zostawienia;
   nie traktować go jako samego do skasowania.
3. **Kontekst folderu** — gdy jeden plik jest trudny do sklasyfikować, patrzeć
   wyżej: na rodzeństwo w tym samym folderze, folder nadrzędny itd. (decyzja
   grupowa zamiast indywidualnej).

## Co zrobiono (pełna implementacja, wszystkie punkty 1–7)

- `src/partition_auditor/engine.py`:
  - `has_personal_signal()` / `reusable_reason()` (jak niżej) + podłączone:
  - `_apply_model()`: gdy `reusable_reason()` zwraca powód, werdykt modelu KEEP/REVIEW
    staje się kandydatem DELETE — List 2 tylko przy confidence ≥ 0.90, braku
    blockerów `list2_blockers` i **gdy plik nie jest bardzo stary**; inaczej REVIEW.
    KEEP_HIGH_VALUE nie jest już nadawane plikom odzyskiwalnym.
  - `_decide_one()` pool B: gdy model wyraźnie mówi reusable (kategoria
    system/cache/download bez sygnału osobistego) → REVIEW zamiast KEEP
    (decyzja właściciela: demotion tylko przy wyraźnym sygnale).
  - `_is_very_old()` + `RuleSet.old_file_years` (domyślnie i w
    `rules/decision_rules.yaml`: **15 lat**): stare pliki nigdy nie dostają
    automatycznego DELETE z ręki modelu → REVIEW z powodem. Pool A (pewne
    systemowe) i duplikaty systemowe wyłączone — tylko ścieżka modelu.
- `src/partition_auditor/classifier.py` — system prompt (`build_messages`):
  KEEP tylko dla prywatnych/unikalnych plików; odzyskiwalne = kandydat DELETE;
  przy trudnej klasyfikacji decydować spójnie z `sibling_folder`/`parent_folder`;
  Downloads mogą zawierać treści osobiste — REVIEW przy wątpliwościach.
  **`PROMPT_VERSION` zostawione 1** (decyzja właściciela; cache AI z poprzednich
  skanów nie zostaje unieważnione — przy kolejnym skanie stare decyzje KEEP dla
  plików systemowych mogą wrócić z cache; odwrócenie gwarantuje silnik).
- `tests/test_engine.py`: 8 nowych testów (reusable→DELETE, sygnał osobisty
  wygrywa, blocker→REVIEW, demotion pool B, stary plik→REVIEW, świeży→List 2,
  stary pool A zostaje List 2). Pełny `pytest -q`: **170 passed, 4 skipped, 0 failed**.

## Ustalenia z właścicielem (podczas implementacji)

1. Próg wieku: **15 lat** (nie 20).
2. `PROMPT_VERSION` **bez podbicia** (ryzyko starych decyzji z cache zaakceptowane).
3. Pool B: demotion tylko przy wyraźnym sygnale reusable z modelu.
4. Uwaga na przyszłość: cały katalog `Users` jest `custom_root_folders` → każda
   ścieżka pod `Users` ma blocker „protected area” i nigdy nie trafia do List 2
   przez model; testy czystej ścieczki DELETE muszą używać lokalizacji poza
   obszarami chronionymi (np. `Program Files/Foo/`).

## Zakończenie audytu

Wcześniejsza część sesji (audyt wdrożenia planów optymalizacji) zamknięta — nie wznawiać.

## Kontekst techniczny (dla kontynuacji)

- Repo: `C:\Users\Admin\Repos\DataKeepr`, gałąź `master`, shell git-bash
  (`cd /c/Users/Admin/Repos/DataKeepr && ...`).
- Pipeline decyzji: `decide_all()` → `_decide_one()` → pool A (systemowe →
  List 2), pool B (osobiste w obszarze chronionym → KEEP), pool C →
  `_apply_model()` (wynik LLM). Potem `_apply_duplicates()`, a na końcu bramka
  `list2_blockers()` demotuje z List 2 do REVIEW przy jakimkolwiek blockerze.
- Kategorie/pochodzenia w `classifier.py`: `CATEGORIES`, `ORIGINS`; walidacja
  `validate_response()` (linia ~206) — DELETE już zabronione przy sygnale
  osobistym; analogicznej bramki dla KEEP brakuje.
- `list2_blockers` (engine.py ~159) — nigdy nie osłabiać; to jedyna bariera
  przed skasowaniem danych osobowych.
- Testy: `tests/test_engine.py`, `tests/test_classifier.py`; uruchamiać przez
  `python -m pytest` z `.venv` repo. Dwa testy `tests/test_scanner.py` już przed
  zmianami nie przechodzą na Windows (ctime/atime — kwestia platformy), a
  `tests/test_scale.py` nie zbiera się na Windows (import `resource`).
- Wcześniejsza część sesji (audyt wdrożenia planów optymalizacji) zamknięta —
  raport zgodności został już wydany użytkownikowi; nie wznawiać.

## Ryzyka

- Nie wolno osłabić `list2_blockers` ani reguł `never_delete_extensions` /
  `never_delete_dirs_globs` (`rules/decision_rules.yaml`) — to ochrona danych
  osobowych.
- Odwrócenie polityki KEEP musi respektować §9.1 FINAL_PLAN (typy osobiste
  i poczta nigdy nie trafiają do List 2). Rozjazd między nową polityką
  właściciela a FINAL_PLAN.md §9 wymaga decyzji przy implementacji punktu 1 —
  najbezpieczniej: odzyskiwalne → nigdy KEEP, ale przy blokadach → REVIEW,
  nie DELETE.
- Przed zmianami w promptach rozważyć `PROMPT_VERSION` — inaczej cache AI
  zwróci przestarzałe decyzje.

## Następny konkretny krok

Zmodyfikować `_apply_model()` i `_decide_one()` w `src/partition_auditor/engine.py`
tak, by `reusable_reason()` (już dodane) odbierało KEEP plikom rozpoznanym jako
odzyskiwalne, a następnie dodać wyjątki wieku, folderu Pobrane i kontekstu
folderu (punkty 2–4 wyżej) wraz z testami.
