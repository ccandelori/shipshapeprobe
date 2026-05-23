(ns test-keys
  "Standalone diagnostic for the picker keypress + tab issues.
   Run: npx --no-install nbb scripts/test-keys.cljs

   Press keys. Both counters should advance by 1 per physical press. If
   they jump by 4, the keypress fan-out is happening at the program /
   screen layer, not in picker.cljs."
  (:require ["neo-blessed$default" :as blessed]))

(let [screen (blessed/screen
              #js {:smartCSR true :title "k-test" :fullUnicode true})
      n-named (atom 0)
      n-press (atom 0)
      log (blessed/log
           #js {:parent screen
                :top 0 :left 0 :right 0 :bottom 3
                :tags true
                :border #js {:type "line"}
                :label " events "})
      footer (blessed/box
              #js {:parent screen
                   :left 0 :right 0 :bottom 0 :height 3
                   :tags true
                   :border #js {:type "line"}
                   :content " press any key (try 'a' a few times); q to quit"})]
  (.log log (str "Program.instances.length: "
                 (.. blessed -program -instances -length)))
  (.log log (str "Screen.instances.length: "
                 (.-length (.-instances blessed/screen))))
  (.log log "----")
  (.key screen #js ["q" "C-c"]
        (fn [_ _]
          (.destroy screen)
          (js/process.exit 0)))
  (.key screen #js ["a"]
        (fn [_ _]
          (swap! n-named inc)
          (.log log (str "screen.key('a') fired #" @n-named))
          (.render screen)))
  (.on screen "keypress"
       (fn [ch key]
         (swap! n-press inc)
         (.log log (str "screen.keypress #" @n-press
                        " full=" (.-full key)
                        " ch=" (pr-str ch)))
         (.render screen)))
  (.render screen))
