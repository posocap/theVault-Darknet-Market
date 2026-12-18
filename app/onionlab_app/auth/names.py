"""Random usernames: two dictionary words and a number (e.g. "quietotter4821").

Used by the demo when ``[auth] usernames`` is ``suggested`` (prefilled,
the visitor may change it) or ``assigned`` (the visitor must take it).
``username_words`` may name a word list of your own (one word per line,
relative paths are read from site/): with it, two words are drawn from
that list instead of the built-in adjective + noun pair.
"""

from __future__ import annotations

import os
import re
import secrets

ADJECTIVES = """
able acid aged airy alert alive amber ample angry apt arctic ashen awake azure
bald balmy bare basic bent big bitter black bland blank bleak blind blond blue
blunt bold bony brave brief bright brisk broad bronze brown brute busy calm
candid civil clean clear clever close cloudy coarse cold cool copper coral cosmic
cozy crisp cubic curly curved cyan damp dapper daring dark dear deep dense dim
dizzy dry dual dull dusky dusty eager early earthy easy elder empty epic equal
even exact faint fair false fancy far fast fat fierce fine firm first fixed flat
fleet fond foggy formal frank free fresh frosty full funny fuzzy gentle giant
gilded glad glossy golden good grand grassy grave gray great green grim gusty
happy hard hazel hazy heavy hidden high hollow honest humble hungry husky icy
idle inner iron ivory jade jolly keen kind lame large last late lazy lean
level light lilac limp little live lone long loose loud lost loyal lucky lunar
lush mad magic major manic mellow merry mild minor misty modern moist molten
mossy murky muted naive narrow native neat new nimble noble north novel odd
olive open orange outer pale paper past pastel patient peach plain plucky plush
polar polite prime proud pure purple quick quiet rapid rare raw ready real red
regal rich rigid ripe rising robust rocky rosy rough round royal ruby rugged
rustic rusty sable sacred safe salty sandy savvy scarlet secret serene shady
sharp shiny short shy silent silky silver simple sleek slim slow small smart
smoky smooth snowy sober soft solar solid sonic sour south spare spicy stark
steady steel steep stern stiff still stone stormy stout strange strong sturdy
subtle sudden sunny super sweet swift tall tame tawny teal tender thick thin
tidal tidy tiny tired topaz tough tribal true twin urban usual vague valid
vast velvet vivid violet warm wary wavy weary west wet white whole wide wild
windy wintry wise witty wooden woolly young zesty
"""

NOUNS = """
acorn adder agate alder alley amber anchor angler ant anvil apple arch arrow
ash aspen atlas atom aurora badger bagel bamboo banjo barley barn basil bat bay
beacon beak bean bear beaver bee beetle bell berry birch bird bison blade blaze
bloom boar boat bolt bone book boot bough boulder bow bramble branch bread breeze
brick bridge brook broom buck bugle bull bunny bush cabin cactus camel candle
canoe canyon cape carbon cargo carp castle cat cedar cell chalk cherry chest
cider cinder citrus clam cliff clock clover cloud coast cobra comet compass
condor coral cove cow coyote crab crane crater creek cricket crow crown cub
cupid cypress daisy dawn deer delta desert dingo dolphin donkey dove dragon
drift drum duck dune dusk eagle echo eel elk elm ember emu falcon fawn fern
ferret field finch fir fish flame flint flute fog forest fox frog frost galaxy
garden garnet gecko geyser ghost glacier glade goat goose gopher grain granite
grape grove gull hammer harbor hare harp hawk hazel heath hedge heron hill
hive holly hornet horse hound husky ibex iguana inlet iris island ivy jackal
jaguar jasper jay jelly jewel kayak kelp kestrel kettle kite kiwi koala lagoon
lake lamb lantern lark laurel lava leaf lemon lemur leopard lily lime linden
lion lizard llama lobster locust lotus lynx magnet magpie mamba mango maple
marble marlin marsh meadow melon mesa meteor midge mink mint mist mole monk
moon moose moss moth mouse mule nebula nectar nest newt night nomad oak oasis
ocean ocelot olive onyx opal orbit orca orchid osprey otter owl ox oyster panda
panther parrot peach pearl pebble pecan pelican pepper perch petal pigeon pike
pine plum pony poplar poppy prairie prism puffin puma quail quartz rabbit raven
reed reef ridge river robin rock rook rose rover ruby sage salmon sand sapling
saturn seal shadow shark sheep shell shore shrew sky slate sloth snail snake
sparrow spider spruce squid star stone stork storm stream summit sun swan
swift talon tapir thistle thorn thrush tide tiger timber toad topaz torch
toucan tower trout tulip tundra turtle valley vapor viper violet vole wagon
walnut walrus wasp wave whale wheat willow wind wolf wombat wren yak yew zebra
"""

WORD_RE = re.compile(r"^[a-z]{2,12}$")


def _words(blob: str) -> tuple:
    return tuple(sorted({w for w in blob.split() if WORD_RE.match(w)}))


class NameGenerator:
    def __init__(self, options: dict, site_dir: str = ""):
        path = str(options.get("username_words", "")).strip()
        self.lists = (_words(ADJECTIVES), _words(NOUNS))
        if path:
            if not os.path.isabs(path):
                path = os.path.join(site_dir, path)
            with open(path, encoding="utf-8") as fh:
                words = _words(fh.read(1 << 20).lower())
            if len(words) < 50:
                raise ValueError("username_words needs at least 50 words of 2-12 letters a-z")
            self.lists = (words, words)
        try:
            self.digits = int(options.get("username_digits", 4))
        except ValueError:
            raise ValueError("username_digits must be a whole number")
        if not 2 <= self.digits <= 6:
            raise ValueError("username_digits must be from 2 to 6")

    def generate(self, max_length: int = 32) -> str:
        while True:
            name = (secrets.choice(self.lists[0]) + secrets.choice(self.lists[1])
                    + str(secrets.randbelow(10 ** self.digits)).zfill(self.digits))
            if len(name) <= max_length:
                return name
