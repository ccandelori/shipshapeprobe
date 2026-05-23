(ns shipshape.tui.dashboard
  "Live dashboard widgets for `run-tui`. The runner owns one blessed
   screen across the session; this namespace mounts dashboard widgets on
   it (header, probe list, latest-finding box, footer) and renders
   snapshots passed in by the runner.

   Per-probe rows show a status glyph + name + finding count. The probe
   list is selectable; the runner queries `selected-probe` and binds `s`
   (skip) / `r` (rerun) on the selected row."
  (:require ["neo-blessed$default" :as blessed]
            [clojure.string :as str]))

(def ^:private state-glyphs
  {:pending   "[ ]"
   :running   "[*]"
   :done      "[v]"
   :error     "[x]"
   :skipped   "[-]"
   :rerunning "[~]"})

(def ^:private severity-colors
  {:critical "red"
   :high     "red"
   :medium   "yellow"
   :low      "blue"
   :info     "blue"})

(defn- pad-right [s n]
  (let [s (str s)]
    (if (>= (count s) n)
      s
      (str s (apply str (repeat (- n (count s)) " "))))))

(defn- fmt-elapsed [ms]
  (let [total-s (max 0 (Math/floor (/ ms 1000)))
        m (Math/floor (/ total-s 60))
        s (mod total-s 60)
        pad #(if (< % 10) (str "0" %) (str %))]
    (str (pad m) ":" (pad s))))

(defn- severity-tag [sev]
  (let [color (get severity-colors sev "white")]
    (str "{" color "-fg}" (str/upper-case (name sev)) "{/}")))

(defn- status-row [{:keys [probe-name state findings-count]}]
  (let [glyph (get state-glyphs state (:pending state-glyphs))
        label (pad-right (name probe-name) 16)
        count-part (if (pos? findings-count)
                     (str findings-count " finding"
                          (if (= 1 findings-count) "" "s"))
                     "")]
    (str glyph " " label count-part)))

(defn- header-text [{:keys [config started-at]}]
  (let [elapsed (fmt-elapsed (- (js/Date.now) (or started-at (js/Date.now))))]
    (str "{bold}shipshapesec{/bold}"
         "   Target: " (:target config)
         "   WS: " (:ws config)
         "   Elapsed: " elapsed)))

(defn- probe-items [{:keys [probes]}]
  (mapv status-row probes))

(defn- latest-finding-text [{:keys [latest-finding]}]
  (if-not latest-finding
    "Latest finding: (waiting...)"
    (let [{:keys [title severity endpoint description]} latest-finding]
      (str "Latest finding:\n"
           "  [" (severity-tag severity) "] " (or title "(untitled)")
           (when endpoint (str "\n  " endpoint))
           (when description (str "\n  " description))))))

(defn new-screen!
  "Creates a fresh blessed screen. The runner calls this once per session
   and reuses the screen across picker/dashboard/browser phases.

   smartCSR is deliberately OFF: it's blessed's per-cell rendering
   optimisation, but with our multi-pane layout it leaves phantom
   characters behind when adjacent panes' content shrinks. The cost is
   slightly more bytes to the terminal per redraw — invisible at human
   speeds, worth it for a clean view."
  []
  (blessed/screen
   #js {:smartCSR false
        :title "shipshapesec"
        :fullUnicode true}))

(defn mount!
  "Mounts dashboard widgets onto `screen`. Returns the widget map. Probes
   widget is a list so the user can navigate rows with up/down/j/k while
   probes are running."
  [screen]
  (let [header (blessed/box
                #js {:parent screen
                     :top 0 :left 0 :right 0 :height 3
                     :border #js {:type "line"}
                     :tags true
                     :content ""
                     :padding #js {:left 1 :right 1}})
        probes (blessed/list
                #js {:parent screen
                     :top 3 :left 0 :right 0 :height "40%"
                     :label " Probes "
                     :border #js {:type "line"}
                     :tags true
                     :keys true
                     :vi true
                     :mouse true
                     :scrollable true
                     :style #js {:selected #js {:bg "blue" :fg "white"}}})
        latest (blessed/box
                #js {:parent screen
                     :top "50%" :left 0 :right 0 :bottom 3
                     :label " Latest finding "
                     :border #js {:type "line"}
                     :tags true
                     :content ""
                     :padding #js {:left 1 :right 1}})
        footer (blessed/box
                #js {:parent screen
                     :left 0 :right 0 :bottom 0 :height 3
                     :border #js {:type "line"}
                     :tags true
                     :content " [jk] nav  [s] skip selected  [r] rerun selected  [q] stop & browse"
                     :padding #js {:left 1 :right 1}})]
    {:screen screen
     :header header
     :probes probes
     :latest latest
     :footer footer}))

(defn render!
  "Pushes `snapshot` into each widget and asks the screen to redraw. The
   selected row index is honoured so the cursor sticks during reflows.

   `setItems` and `select` both emit `select item` on the list, which a
   caller-side handler will typically re-route into another `render!`
   — set `_dashboard_rendering` on the screen as a re-entry flag so the
   handler can bail out for the duration of this call."
  [{:keys [screen header probes latest]} snapshot]
  (set! (.-_dashboard_rendering screen) true)
  (.setContent header (header-text snapshot))
  (.setItems probes (clj->js (probe-items snapshot)))
  (when-let [idx (:selected-idx snapshot)]
    (.select probes idx))
  (set! (.-_dashboard_rendering screen) false)
  (.setContent latest (latest-finding-text snapshot))
  (.render screen))

(defn rendering?
  "True while `render!` is mid-call, so a `select item` handler can skip
   the recursive re-render path."
  [{:keys [screen]}]
  (boolean (.-_dashboard_rendering screen)))

(defn detach!
  "Tears widgets off the screen so the next phase can repaint."
  [widgets]
  (doseq [k [:header :probes :latest :footer]
          :let [w (get widgets k)]
          :when w]
    (.detach w))
  (.render (:screen widgets)))

(defn create-screen!
  "Back-compat shim: creates a screen AND mounts the dashboard widgets
   on it in one shot. Retained so existing callers compile; the session
   runner uses `new-screen!` + `mount!` separately for the multi-phase
   flow."
  []
  (let [screen (new-screen!)]
    (assoc (mount! screen) :screen screen)))

(defn destroy!
  "Tears the screen down so the terminal returns to its previous state."
  [{:keys [screen]}]
  (when screen (.destroy screen)))
