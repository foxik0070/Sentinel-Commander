import sys
if 'sqlite3' not in sys.modules:
    # Only when nobody has opened a database yet (the server switches first thing in __main__): two SQLite
    # libraries in one process drop each other's file locks and damage the database.
    try:
        __import__('pysqlite3')
        sys.modules['sqlite3'] = sys.modules.pop('pysqlite3')
    except ImportError:
        pass

import os
import re
import shutil
import sqlite3
import math
import hashlib
import chromadb
import requests
import time
import threading
import collections
from urllib.parse import quote
from . import config
from . import kb_paths
from . import utils

# 510: Above this cosine distance a chunk is unrelated to the query and does
# not belong in the context. 0 = identical, 1 = orthogonal, 2 = opposite. The
# value 0.6 is deliberately lenient — better to let a borderline chunk through
# than drop a useful one; the point is to filter obvious nonsense, not tune relevance.
RAG_MAX_DISTANCE = float(getattr(config, 'RAG_MAX_DISTANCE', 0.6) or 0.6)


def filter_by_distance(result, max_distance):
    """Extracts only sufficiently close documents from a ChromaDB response.

    Returns (documents, distances). `distances` is None when the response is
    empty or contains no distances — the caller then has nothing to filter
    and must behave as before (otherwise a silent change of the response format
    would mean RAG stops returning anything).
    """
    if not result:
        return [], None
    docs_all = (result.get('documents') or [[]])[0] or []
    dists_all = (result.get('distances') or [None])[0]
    if not docs_all:
        return [], None
    if not dists_all or len(dists_all) != len(docs_all):
        return list(docs_all), None          # no distances, no filtering
    keep = [d for d, dist in zip(docs_all, dists_all) if dist is not None
            and dist <= max_distance]
    return keep, list(dists_all)


_SEGMENT_DIR = re.compile(r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
# what Chroma writes for a vector segment; a directory holding anything else is not ours to delete
_SEGMENT_FILES = {"header.bin", "data_level0.bin", "length.bin", "link_lists.bin", "index_metadata.pickle"}


def remove_orphan_segments(path):
    """Deletes the segment directories under Chroma's `path` that its `segments` table no longer names. Nothing is
    deleted when the table cannot be read or names nothing. -> number of directories removed."""
    database = os.path.join(path or "", "chroma.sqlite3")
    if not path or not os.path.isfile(database):
        return 0
    try:
        conn = sqlite3.connect("file:%s?mode=ro" % quote(os.path.abspath(database)), uri=True, timeout=30)
        try:
            used = {row[0] for row in conn.execute("SELECT id FROM segments")}
        finally:
            conn.close()
    except sqlite3.Error:
        return 0
    if not used:
        return 0
    removed = 0
    with os.scandir(path) as entries:
        for entry in entries:
            if entry.name in used or not _SEGMENT_DIR.match(entry.name) or not entry.is_dir(follow_symlinks=False):
                continue
            with os.scandir(entry.path) as files:
                if not all(f.name in _SEGMENT_FILES and f.is_file(follow_symlinks=False) for f in files):
                    continue
            shutil.rmtree(entry.path, ignore_errors=True)
            removed += 1
    return removed

_SEPARATOR = "<<<SENTINEL_ENTRY>>>"


class RAGEngine:
    _learned = frozenset()                      # chunks that came from closed findings

    def __init__(self):
        self.collection_name = "sentinel_kb"
        self.is_ready = False
        self.db_lock = threading.Lock()

        db_path = getattr(config, "CHROMADB_PATH", "")
        if db_path and not os.path.exists(db_path):
            os.makedirs(db_path, exist_ok=True)

        utils.log_message(f"RAG: Initializing Vector DB at {db_path}")
        self.client = None
        self.collection = None
        self.kb_chunks = []
        self._learned = set()
        self._idf = {}
        self.kb_file = getattr(config, "KB_FILE_PATH", "")
        self.last_load_time = 0
        self.stats = {
            "model_name": "nomic-embed-text",
            "total_embeddings": 0,
            "last_latency": 0.0,
            "latencies": collections.deque(maxlen=50)
        }

        self._load_text_chunks()
        
        try:
            if db_path:
                self.client = chromadb.PersistentClient(path=db_path)
                self.collection = self.client.get_or_create_collection(
                    name=self.collection_name,
                    metadata={"hnsw:space": "cosine"} 
                )
                self._remove_orphans()          # what earlier versions left behind
        except Exception as e:
            utils.log_message(f"RAG Critical Init Error: {e}")
            self.client = None

    def initialize_background(self):
        t = threading.Thread(target=self._ingest_worker, daemon=True, name="RAG-Indexer")
        t.start()

    def _ingest_worker(self):
        try:
            self.ingest_knowledge_base()
        except Exception as e:
            utils.log_message(f"RAG Background Worker Error: {e}")

    def get_status(self, lang="en"):
        cs = lang == "cs"
        if cs:
            status_suffix = "" if self.is_ready else " (připravuje se)"
        else:
            status_suffix = " (Ready)" if self.is_ready else " (Indexing...)"
        count = 0
        if self.client and self.collection:
            try:
                count = self.collection.count()
            except: pass
            return (f"hledání podle významu i slov, částí: {count}" if cs else f"Vector DB ({count} items)") + status_suffix
        n = len(self.kb_chunks)
        return f"hledání jen podle slov, částí: {n}" if cs else f"Text Search Only ({n} chunks)"

    def _learned_file(self) -> str:
        """File with learned chunks (resolved issues) — survives a restart."""
        data_dir = getattr(config, 'DATA_DIR', '/var/lib/sentinel-commander')
        return os.path.join(data_dir, 'learned_kb.txt')

    def _kb_files(self):
        """The configured knowledge base and the one built from the UI of a package installation."""
        if not self.kb_file:
            return []
        return [p for p in dict.fromkeys((self.kb_file, *kb_paths.files())) if os.path.isfile(p)]

    def _load_text_chunks(self):
        chunks = []
        self._learned = set()
        for path in (*self._kb_files(), self._learned_file()):
            if not path or not os.path.exists(path):
                continue
            try:
                with open(path, 'r', encoding='utf-8', errors='replace') as f:
                    content = f.read()
                if _SEPARATOR in content:
                    parts = [c.strip() for c in content.split(_SEPARATOR) if c.strip()]
                    if path == self._learned_file():
                        self._learned.update(parts)
                    chunks.extend(parts)
                else:
                    # 514: the main KB has no separators — split by sections, not
                    # fixed blocks. A fixed length cuts a procedure in the middle
                    # and the model gets half of the instructions.
                    from . import rag_utils
                    chunks.extend(rag_utils.split_by_structure(content))
            except Exception as e:
                utils.log_message(f"RAG chunk load error ({path}): {e}")
        if chunks:
            # 513: the same insight stored three times eats context at the expense of others
            try:
                from . import rag_utils
                before = len(chunks)
                chunks = rag_utils.dedupe_chunks(chunks)
                if before != len(chunks):
                    utils.log_message(f"RAG: {before - len(chunks)} duplicate chunks dropped")
            except Exception as e:
                utils.log_message(f"RAG dedupe failed: {e}")
            self.kb_chunks = chunks
            self._build_idf_index()

    def add_learned_chunk(self, text: str, source: str = "learned") -> bool:
        """428: Adds a learned insight to the KB — file + incremental vector index."""
        text = (text or "").replace(_SEPARATOR, " ").strip()       # a text cannot start an entry of its own
        if not text:
            return False
        try:
            lf = self._learned_file()
            os.makedirs(os.path.dirname(lf), exist_ok=True)
            with open(lf, 'a', encoding='utf-8') as f:
                f.write("\n" + _SEPARATOR + "\n" + text + "\n")
        except Exception as e:
            utils.log_message(f"RAG learned-file write error: {e}")
        # 513: do not add what is already there — a duplicate only eats context
        if any(' '.join(text.lower().split()) == ' '.join(c.lower().split())
               for c in self.kb_chunks[-200:]):
            utils.log_message("RAG: learned chunk is a duplicate, skipped")
            return True
        self.kb_chunks.append(text)
        self._learned.add(text)
        self._build_idf_index()
        if self.client and self.collection:
            try:
                emb = self._get_embedding(text)
                if emb:
                    cid = hashlib.md5(text.encode()).hexdigest()
                    with self.db_lock:
                        self.collection.add(ids=[cid], documents=[text],
                                            embeddings=[emb],
                                            metadatas=[{"source": source}])
            except Exception as e:
                utils.log_message(f"RAG learned-chunk index error: {e}")
        utils.log_message(f"RAG: learned new chunk ({source}, {len(text)} chars)")
        return True

    def forget_learned(self):
        """Deletes everything learned from closed findings: the file, the chunks and their vectors."""
        gone = self._learned
        try:
            os.remove(self._learned_file())
        except FileNotFoundError:
            pass
        self._learned = set()
        self.kb_chunks = [c for c in self.kb_chunks if c not in gone]
        self._build_idf_index()
        if self.collection and gone:
            with self.db_lock:
                self.collection.delete(ids=[hashlib.md5(c.encode()).hexdigest() for c in gone])

    def _joined(self, docs):
        """The context for the model. What was learned from findings holds text of logs: it is marked as data."""
        from . import ai_guard
        return "\n\n".join(ai_guard.untrusted(d, "poznámka z uzavřeného nálezu") if d in self._learned else d for d in docs)

    def _build_idf_index(self):
        N = len(self.kb_chunks)
        if N == 0:
            self._idf = {}
            return
        df = collections.Counter()
        for chunk in self.kb_chunks:
            df.update(set(chunk.lower().split()))
        self._idf = {term: math.log((N + 1) / (count + 1)) for term, count in df.items()}

    def _get_embedding(self, text):
        if not text or not text.strip(): return None
        if not self.client: return None

        return self._get_embedding_ollama(text)

    def _get_embedding_ollama(self, text):
        """nomic-embed-text embedding via OpenAI /v1/embeddings (typically the AI gateway).
        Address: EMBEDDING_OLLAMA_URL, otherwise the base of OLLAMA_URL."""
        start_ts = time.time()
        try:
            emb_base = (getattr(config, 'EMBEDDING_OLLAMA_URL', '') or '').rstrip('/')
            if not emb_base:
                emb_base = config.OLLAMA_URL.split('/v1/')[0].rstrip('/')
            if emb_base.endswith('/v1'):
                emb_base = emb_base[:-3]
            url = f"{emb_base}/v1/embeddings"
            payload = {"model": "nomic-embed-text", "input": text}
            headers = {"Authorization": f"Bearer {config.OLLAMA_API_KEY}"} if config.OLLAMA_API_KEY else {}

            resp = requests.post(url, json=payload, headers=headers, timeout=60)

            if resp.status_code in (404, 501):     # no such model, or a server without embeddings
                utils.log_message(f"RAG: no embeddings from the server (HTTP {resp.status_code}, model 'nomic-embed-text'). "
                                  "Disabling Vector DB, using text search.")
                self.client = None
                return None

            resp.raise_for_status()
            latency = time.time() - start_ts
            self.stats["total_embeddings"] += 1
            self.stats["last_latency"] = latency
            self.stats["latencies"].append(latency)
            data = resp.json()
            # OpenAI format: {"data": [{"embedding": [...]}]}
            # Ollama format: {"embedding": [...]}
            if "data" in data and data["data"]:
                return data["data"][0].get("embedding")
            return data.get("embedding")

        except Exception as e:
            utils.log_message(f"RAG Embedding Error: {e}")
            return None

    def ingest_knowledge_base(self):
        if not self.client or not self.kb_file:
            self._load_text_chunks()
            utils.log_message("RAG: Text Search Only mode active.")
            self.is_ready = True
            return

        try:
            current_mtime = [os.path.getmtime(p) for p in self._kb_files()]
        except FileNotFoundError:
            current_mtime = []
        if not current_mtime:
            utils.log_message("RAG: KB file not found. Text Search Only mode active.")
            self.is_ready = True
            return

        if current_mtime == self.last_load_time:
            try:
                if self.collection.count() > 0:
                    self.is_ready = True
                    return
            except Exception as e:
                utils.log_message(f"RAG collection count error: {e}")

        utils.log_message("Starting RAG: Indexing Knowledge Base...")
        self.is_ready = False
        self._load_text_chunks()
        
        if not self.kb_chunks: 
            self.is_ready = True
            return

        try:
            # 433: Embeddings cache — the chunk hash is also the ID in the Chroma collection,
            # so unchanged chunks need not be embedded again (expensive on NPU/CPU)
            cached: dict = {}
            try:
                if self.collection:
                    all_hashes = [hashlib.md5(c.encode()).hexdigest() for c in self.kb_chunks]
                    got = self.collection.get(ids=all_hashes, include=['embeddings'])
                    got_embs = got.get('embeddings')
                    if got_embs is not None:
                        cached = {cid: emb for cid, emb in zip(got.get('ids', []), got_embs)
                                  if emb is not None and len(emb)}
            except Exception as ce:
                utils.log_message(f"RAG: embedding cache lookup failed ({ce}) — full re-embed")

            reused = 0
            ids, documents, embeddings, metadatas = [], [], [], []

            for i, chunk in enumerate(self.kb_chunks):
                if not self.client: break
                chunk_id = hashlib.md5(chunk.encode()).hexdigest()
                emb = cached.get(chunk_id)
                if emb is not None:
                    reused += 1
                else:
                    emb = self._get_embedding(chunk)
                if emb is not None and len(emb):
                    ids.append(chunk_id)
                    documents.append(chunk)
                    embeddings.append(list(emb))
                    metadatas.append({"source": "kb_file", "index": i})
                else:
                    if not self.client: break

            if reused:
                utils.log_message(f"RAG: reused {reused}/{len(self.kb_chunks)} cached embeddings")

            if ids and self.client:
                with self.db_lock:
                    utils.log_message("RAG: Acquiring DB lock for write...")
                    try:
                        self.client.delete_collection(self.collection_name)
                        self.collection = self.client.get_or_create_collection(name=self.collection_name, metadata={"hnsw:space": "cosine"})
                        self.collection.add(ids=ids, documents=documents, embeddings=embeddings, metadatas=metadatas)
                        utils.log_message(f"RAG: Successfully indexed {len(ids)} chunks.")
                        self._remove_orphans()
                    except Exception as db_e:
                         utils.log_message(f"RAG DB Write Error: {db_e}")
                         raise db_e
            else:
                utils.log_message("RAG: Using Text Search Only (No embeddings generated).")
            
            self.last_load_time = current_mtime
            self.is_ready = True
            
        except Exception as e:
            utils.log_message(f"RAG Ingest Error: {e}")
            self.is_ready = True

    def _remove_orphans(self):
        """delete_collection leaves the directories of its segments on disk, one more with every reindex."""
        try:
            removed = remove_orphan_segments(getattr(config, "CHROMADB_PATH", ""))
            if removed:
                utils.log_message(f"RAG: removed {removed} directories of deleted index segments")
        except Exception as e:  # noqa: BLE001 — housekeeping must never stop the index
            utils.log_message(f"RAG: could not remove old index directories: {e}")

    def _text_fallback(self, query, limit=3):
        if not self.kb_chunks: return "KB Empty."
        q_lower = query.lower()
        q_terms = q_lower.split()
        if not q_terms: return "No text match found."

        idf = self._idf
        scored = []

        for chunk in self.kb_chunks:
            c_lower = chunk.lower()
            c_words = c_lower.split()
            c_len = max(len(c_words), 1)

            score = 0.0
            for term in q_terms:
                tf = c_lower.count(term) / c_len
                score += tf * idf.get(term, 1.0)

            if score <= 0:
                continue

            # Phrase match bonus
            if len(q_terms) > 1 and q_lower in c_lower:
                score *= 3.0

            # Header line bonus — match on ##, FILE:, CONTEXT: lines
            for line in chunk.splitlines():
                ls = line.strip().lower()
                if ls.startswith(('#', 'file:', 'context:')):
                    if any(t in ls for t in q_terms):
                        score *= 2.0
                        break

            scored.append((score, chunk))

        scored.sort(key=lambda x: x[0], reverse=True)

        # 510: the relevance filter must apply here too. A non-zero score means
        # nothing by itself — a Czech preposition ("na", "s") hits almost
        # everything, so even a completely unrelated query got an answer. We require
        # at least one MEANINGFUL term from the query to appear in the chunk.
        significant = [t for t in q_terms if len(t) >= 4]
        if significant:
            scored = [(s, c) for s, c in scored
                      if any(t in c.lower() for t in significant)]

        results = [x[1] for x in scored[:limit]]

        if results: return self._joined(results)
        return "No text match found."
    
    def get_metrics(self):
        avg_lat = 0
        if self.stats["latencies"]:
            avg_lat = sum(self.stats["latencies"]) / len(self.stats["latencies"])
        
        return {
            "rag_model": self.stats["model_name"],
            "rag_total_vectors": self.stats["total_embeddings"],
            "rag_last_time": f"{self.stats['last_latency']:.3f}s",
            "rag_avg_time": f"{avg_lat:.3f}s",
            "rag_db_items": self.collection.count() if (self.client and self.collection) else 0,
            "rag_chunks_loaded": len(self.kb_chunks)
        }

    def _rerank_docs(self, query, docs, dists, n_results):
        """511/515: Re-ranks the documents and remembers the citations (512).

        A failure must not break the search — without re-ranking the result is
        worse, but still usable.
        """
        try:
            from . import rag_utils
            cands = [{"doc": d, "distance": (dists[i] if dists and i < len(dists) else None)}
                     for i, d in enumerate(docs)]
            top = rag_utils.rerank(query, cands, top_n=n_results)
            self.last_citations = rag_utils.build_citations(top)
            return [c['doc'] for c in top]
        except Exception as e:
            utils.log_message(f"RAG rerank failed: {e}")
            return docs[:n_results]

    def search(self, query, n_results=3, max_distance=None):
        """510: Returns only chunks that really relate to the query.

        Top-N used to be returned always — even when the nearest chunk had
        nothing to do with the query. The model then took it as context and got
        confused. Better empty than unrelated context: without it the model says
        "I don't know", with it the model invents an answer based on unrelated text.

        The collection uses cosine distance (0 = identical, 1 = unrelated).
        """
        if not self.is_ready:
            return self._text_fallback(query, n_results)

        limit = RAG_MAX_DISTANCE if max_distance is None else max_distance
        if self.client and self.collection:
            try:
                emb = self._get_embedding(query)

                if emb:
                    with self.db_lock:
                        # 515: take a wider selection and re-rank — vectors give a rough
                        # order, a literal match (hostname, error code) corrects it.
                        res = self.collection.query(
                            query_embeddings=[emb], n_results=max(n_results * 4, 12),
                            include=['documents', 'distances'])
                        docs, dists = filter_by_distance(res, limit)
                        if docs:
                            docs = self._rerank_docs(query, docs, dists, n_results)
                            self.stats['rag_filtered'] = self.stats.get('rag_filtered', 0) + \
                                (len((res or {}).get('documents', [[]])[0] or []) - len(docs))
                            return self._joined(docs)
                        if dists is not None:
                            # Something was found, but nothing close enough — silence is
                            # the right answer, not reaching for the fallback.
                            utils.log_message(
                                f"RAG: dropped everything, nearest distance "
                                f"{min(dists):.2f} > threshold {limit}")
                            return ""
            except Exception as e:
                utils.log_message(f"RAG Vector Search failed: {e}")

        return self._text_fallback(query, n_results)

rag_system = RAGEngine()
