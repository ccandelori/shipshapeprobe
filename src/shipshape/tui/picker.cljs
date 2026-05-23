(ns shipshape.tui.picker
  "Pre-run configuration picker. Mounts a blessed form on `screen` so the
   operator can edit target, login, output, and probe selection before
   launch. Pre-populates from the CLI-parsed defaults so power users who
   already typed flags can submit immediately.

   Resolves to `{:action :start :config m}` once the user confirms, or
   `{:action :quit}` on Ctrl-C. Detaches its widgets before resolving so
   the next phase can mount on the same screen.

   Why a `blessed/form` wraps everything: the form's `keys: true` option
   wires tab/shift-tab into `focusNext`/`focusPrevious` across its
   children, and for textbox children specifically the form emits a
   synthetic backspace+escape so the `\\t` blessed inserts gets erased
   and the textbox exits input mode cleanly before focus moves."
  (:require ["neo-blessed$default" :as blessed]
            [clojure.string :as str]
            [promesa.core :as p]
            [shipshape.probes :as probes]))

(def ^:private text-fields
  "Each text field maps to a config key. Order is render order."
  [{:key :target          :label "Target HTTP"}
   {:key :ws              :label "Target WS"}
   {:key :ship-dir        :label "Ship dir"}
   {:key :out             :label "Out dir"}
   {:key :login           :label "Admin login (email:password)"}
   {:key :non-admin-login :label "Non-admin login (email:password)"}])

(def ^:private field-left 2)
(def ^:private value-left 36)
(def ^:private fields-top 1)

(defn- field-top [idx]
  (+ fields-top (* idx 2)))

(defn- probes-top []
  (+ (field-top (count text-fields)) 1))

(defn- buttons-top [probe-count]
  (+ (probes-top) probe-count 2))

(defn- non-blank
  "Returns `s` when it has non-blank content, else nil. Used to drop empty
   picker inputs so the CLI/default value wins downstream."
  [s]
  (when (and (string? s) (not (str/blank? s))) s))

(defn merge-fields-into-config
  "Folds picker field values back into `base`. Blank fields are dropped so
   defaults from `config/parse-args` still apply. Pure helper, exposed for
   tests."
  [base fields]
  (reduce-kv (fn [acc k v]
               (if-let [val (non-blank v)]
                 (assoc acc k val)
                 acc))
             base
             fields))

(defn- mount-header! [screen]
  (blessed/box
   #js {:parent screen
        :top 0 :left 0 :right 0 :height 1
        :tags true
        :content "{bold}shipshapesec{/bold} — tab moves, space toggles, Start to launch, Ctrl-C exits"}))

(defn- mount-footer! [screen]
  (blessed/box
   #js {:parent screen
        :left 0 :right 0 :bottom 0 :height 1
        :tags true
        :content " [tab/shift-tab] move   [space] toggle   [enter] activate button   [q] quit"}))

(defn- mount-text-field!
  "Mounts label + textbox at row `idx` as form children. Returns the
   textbox so the caller can read its value at submit time."
  [form idx {:keys [key label]} initial]
  (let [top (field-top idx)]
    (blessed/text
     #js {:parent form
          :top top :left field-left :width (- value-left field-left 1) :height 1
          :tags true
          :content (str label ":")})
    (let [box (blessed/textbox
               #js {:parent form
                    :name (name key)
                    :top top :left value-left :right 2 :height 1
                    :inputOnFocus true
                    :style #js {:fg "white" :bg "black"
                                :focus #js {:fg "white" :bg "blue"}}})]
      (.setValue box (or initial ""))
      {:key key :widget box})))

(defn- mount-probe-checkbox!
  "Mounts a probe checkbox row. The checkbox label is the category name."
  [form idx category initial]
  (let [top (+ (probes-top) idx)
        cb (blessed/checkbox
            #js {:parent form
                 :name (str "probe-" (name category))
                 :top top :left (+ field-left 2) :height 1 :width 30
                 :content (name category)
                 :mouse true
                 :checked initial})]
    {:category category :widget cb}))

(defn- mount-probes-label! [form]
  (blessed/text
   #js {:parent form
        :top (field-top (count text-fields)) :left field-left
        :width 30 :height 1
        :content "Probes (space toggles):"
        :tags true}))

(defn- mount-button!
  "Mounts a button at `(top, left)` as a form child."
  [form {:keys [top left width content on-press style]}]
  (let [btn (blessed/button
             #js {:parent form
                  :top top :left left
                  :width width :height 1
                  :align "center"
                  :content content
                  :tags true
                  :mouse true
                  :shrink true
                  :style (or style #js {:bg "blue" :fg "white"
                                        :focus #js {:bg "green" :fg "black"}})})]
    (.on btn "press" on-press)
    btn))

(defn- read-fields [field-widgets]
  (reduce (fn [acc {:keys [key widget]}]
            (assoc acc key (.getValue widget)))
          {}
          field-widgets))

(defn- read-selected-probes [probe-widgets]
  (->> probe-widgets
       (filter (fn [{:keys [widget]}] (.-checked widget)))
       (map :category)
       set))

(defn- initial-probe-set [defaults]
  (let [only (:only defaults)]
    (if (seq only)
      (set only)
      (set (probes/known-categories)))))

(defn- detach-all! [widgets]
  (doseq [w widgets :when w]
    (.detach w)))

(defn mount!
  "Mounts the picker form onto `screen` and resolves to either
   `{:action :start :config m}` or `{:action :quit}`. `defaults` provides
   initial values; typically the CLI-parsed config."
  [screen defaults]
  (js/Promise.
   (fn [resolve _reject]
     (let [header (mount-header! screen)
           footer (mount-footer! screen)
           form (blessed/form
                 #js {:parent screen
                      :top 1 :left 0 :right 0 :bottom 1
                      :keys true
                      :tags true})
           field-widgets (vec
                          (map-indexed
                           (fn [idx fd]
                             (mount-text-field! form idx fd
                                                (get defaults (:key fd))))
                           text-fields))
           probes-label (mount-probes-label! form)
           probe-cats (vec (probes/known-categories))
           initial-probes (initial-probe-set defaults)
           probe-widgets (vec
                          (map-indexed
                           (fn [idx cat]
                             (mount-probe-checkbox! form idx cat
                                                    (contains? initial-probes cat)))
                           probe-cats))
           done? (atom false)
           submit! (atom nil)
           quit! (atom nil)
           start-btn (mount-button! form
                                    {:top (buttons-top (count probe-cats))
                                     :left field-left :width 12
                                     :content " Start "
                                     :on-press (fn [] (@submit!))})
           quit-btn (mount-button! form
                                   {:top (buttons-top (count probe-cats))
                                    :left (+ field-left 14) :width 12
                                    :content " Quit "
                                    :on-press (fn [] (@quit!))
                                    :style #js {:bg "red" :fg "white"
                                                :focus #js {:bg "yellow" :fg "black"}}})
           quit-handler-ref (atom nil)
           finish! (fn [action]
                     (when-not @done?
                       (reset! done? true)
                       (when-let [h @quit-handler-ref]
                         (.unkey screen #js ["q" "C-c"] h))
                       (detach-all! [header footer form])
                       (.render screen)
                       (resolve action)))]
       (reset! submit!
               (fn []
                 (let [fields (read-fields field-widgets)
                       selected (read-selected-probes probe-widgets)
                       merged (-> defaults
                                  (merge-fields-into-config fields)
                                  (assoc :only selected))]
                   (finish! {:action :start :config merged}))))
       (reset! quit! (fn [] (finish! {:action :quit})))
       (let [h (fn [_ _] (@quit!))]
         (reset! quit-handler-ref h)
         (.key screen #js ["C-c"] h))
       (.focus (:widget (first field-widgets)))
       (.render screen)))))
