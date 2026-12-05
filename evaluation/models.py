"""Small deterministic sparse text classifiers, no external dependencies."""
from collections import Counter
import math
import random
import re

from app.detection.preprocessing import normalize


def terms(text):
    words = re.findall(r"\w+", normalize(text))
    return Counter(["w:"+w for w in words] +
                   ["b:"+a+" "+b for a,b in zip(words, words[1:])] +
                   ["c:"+w[i:i+3] for w in words for i in range(len(w)-2)])


class Vectorizer:
    def fit(self, texts):
        counts = Counter()
        for text in texts:
            counts.update(terms(text).keys())
        self.idf = {t: math.log((1+len(texts))/(1+n))+1 for t,n in counts.items() if n >= 2}
        return self

    def transform(self, text):
        values = {t: (1+math.log(n))*self.idf[t] for t,n in terms(text).items() if t in self.idf}
        norm = math.sqrt(sum(v*v for v in values.values())) or 1
        return {t:v/norm for t,v in values.items()}


def sigmoid(value):
    return 1/(1+math.exp(-max(-40,min(40,value))))


class LinearModel:
    def __init__(self, kind):
        self.kind = kind

    def fit(self, xs, ys):
        self.weights = {}
        self.bias = 0.
        order = list(range(len(xs)))
        rng = random.Random(2026)
        for epoch in range(20):
            rng.shuffle(order)
            lr = .25/(1+epoch*.15)
            for i in order:
                x,y = xs[i],ys[i]
                z = self.margin(x)
                sign = 2*y-1
                error = y-sigmoid(z) if self.kind == "logistic" else sign if sign*z < 1 else 0
                for key,val in x.items():
                    self.weights[key] = self.weights.get(key,0.)*(1-lr*.0005)+lr*error*val
                self.bias += lr*error*.1
        return self

    def margin(self,x):
        return self.bias+sum(self.weights.get(k,0.)*v for k,v in x.items())

    def score(self,x):
        # Bounded ranking score, not a calibrated probability.
        return sigmoid(self.margin(x))*100


class NaiveBayes:
    def fit(self,xs,ys):
        counts = [Counter(),Counter()]
        totals = [0.,0.]
        vocab = set()
        for x,y in zip(xs,ys):
            counts[y].update(x)
            totals[y] += sum(x.values())
            vocab.update(x)
        self.weights = {k:math.log((counts[1][k]+1)/(totals[1]+len(vocab)))-
                        math.log((counts[0][k]+1)/(totals[0]+len(vocab))) for k in vocab}
        self.bias = math.log((sum(ys)+1)/(len(ys)-sum(ys)+1))
        return self

    def score(self,x):
        return 100*sigmoid(self.bias+sum(self.weights.get(k,0.)*v for k,v in x.items()))
