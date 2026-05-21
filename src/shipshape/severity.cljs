(ns shipshape.severity)

(def levels [:info :low :medium :high :critical])

(def ^:private level-rank
  (zipmap levels (range)))

(defn valid? [s]
  (contains? level-rank s))

(defn rank [s]
  (get level-rank s))

(defn max-severity
  "Returns the highest severity from a collection of severities,
   or nil if the collection is empty or contains no valid severities."
  [severities]
  (let [valid (filter valid? severities)]
    (when (seq valid)
      (apply max-key rank valid))))

(defn exit-code
  "Maps a severity (or nil) to a shell exit code.
   nil -> 0, :info/:low -> 1, :medium -> 2, :high -> 3, :critical -> 4"
  [s]
  (case s
    :critical 4
    :high 3
    :medium 2
    :low 1
    :info 1
    0))
