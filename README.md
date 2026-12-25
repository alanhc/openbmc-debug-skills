# openbmc-debug-skills

一組給 Claude Code 用的 [Agent Skills](https://docs.claude.com/en/docs/claude-code/skills)，用編譯後的 binary 加上 log 來除錯 OpenBMC 與嵌入式 Linux 的 C/C++ daemon。

原則：**腳本負責取出事實，agent 負責提出假設並用實驗驗證**，不是把整包 log 丟給模型猜。

## 收錄的 Skills

| Skill | 用途 |
|-------|------|
| [`debugging-from-binary-and-logs`](skills/debugging-from-binary-and-logs/SKILL.md) | 手上只有 binary 和 log（原始碼、D-Bus 紀錄、正常版本可有可無）時，找出 daemon 出錯的原因。包含除錯步驟、證據標籤，以及必須分開「已確認」「推論」「未知」的報告格式。 |

## 內附腳本

- **`evidence.py`**：x86-64。把 log 對回函式，列出直接呼叫、callback 註冊、間接呼叫的候選目標、從未出現的 log，以及與正常版本的差異。`--trace` 會在 gdb 下**執行**該程式，觀察間接呼叫實際跳到哪裡。
- **`evidence_arm.py`**：已移除符號的 32-bit ARM（OpenBMC 出貨的 image）。利用 `lg2` 編進 binary 的 `std::source_location`，列出每個 log 呼叫的檔名、行號、函式，並把 journal 文字對回去。

```bash
cd skills/debugging-from-binary-and-logs
python3 scripts/evidence.py --bin BAD --log BAD.log --good GOOD --good-log GOOD.log --trace
python3 scripts/evidence_arm.py PROGRAM [LIB.so...] --journal journal.json
```

## 安裝

```bash
git clone https://github.com/alanhc/openbmc-debug-skills
mkdir -p ~/.claude/skills
cp -r openbmc-debug-skills/skills/debugging-from-binary-and-logs ~/.claude/skills/
```

需要 Linux 或 WSL、Python 3.8+、`binutils`、`gdb`；ARM 腳本另需 `capstone` 與 `pyelftools`。

## 實測結果

在 QEMU 的 Romulus image（OpenBMC CI 2026-12-25 的 build）上，以 journal 的 `CODE_FILE`／`CODE_LINE` 為標準答案，只用 log 文字比對 59 筆 `lg2` log：

| 結果 | 筆數 |
|---|---|
| 對到正確的檔案與行號 | 37（其中 4 筆同時列出其他候選） |
| 只找到呼叫位址 | 14 |
| 沒找到 | 8 |
| 對錯位置 | 0 |

腳本是看著這批 log 改進的，換別的 image 結果可能較差。

## 限制

- `evidence.py` 只支援有符號、非 PIE、接近 `-O0` 的 x86-64 程式；不符合時會直接報錯。
- `evidence_arm.py` 只處理 `lg2` 的 log 與 ARM mode（不含 Thumb、AArch64），也不會產生呼叫圖。
- skill 只用少數案例測過，每種組合一次。
