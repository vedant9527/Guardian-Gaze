/**
 * Gradient-boosted tree ensemble evaluator.
 *
 * The model is trained with XGBoost in training/train.py and exported to a
 * compact JSON format (see exportModel there). Each tree is stored as flat
 * arrays; node i is a leaf when left[i] === -1.
 *
 * XGBoost compares features and thresholds as 32-bit floats, so we round
 * inputs with Math.fround to get bit-identical decisions (checked by the
 * parity test in tests/model.test.ts).
 */

export interface TreeJSON {
  /** feature index per node (-1 for leaves) */
  f: number[];
  /** split threshold per node, or leaf value for leaves */
  t: number[];
  /** left child index, -1 for leaves */
  l: number[];
  /** right child index, -1 for leaves */
  r: number[];
}

export interface ModelJSON {
  features: string[];
  /** base margin (log-odds) added to the sum of tree outputs */
  base: number;
  /** probability above which a flow is called an attack */
  threshold: number;
  trees: TreeJSON[];
}

export class TreeEnsemble {
  readonly features: string[];
  readonly threshold: number;
  private readonly base: number;
  private readonly trees: TreeJSON[];

  constructor(json: ModelJSON) {
    validateModel(json);
    this.features = json.features;
    this.threshold = json.threshold;
    this.base = json.base;
    this.trees = json.trees;
  }

  /** Raw log-odds score for one feature vector. */
  margin(x: ArrayLike<number>): number {
    let sum = this.base;
    for (const tree of this.trees) {
      let i = 0;
      while (tree.l[i] !== -1) {
        const v = Math.fround(x[tree.f[i]]);
        // XGBoost: go left when value < threshold (missing values do not occur here).
        i = v < Math.fround(tree.t[i]) ? tree.l[i] : tree.r[i];
      }
      sum += tree.t[i];
    }
    return sum;
  }

  /** Probability that the flow is an attack. */
  predictProba(x: ArrayLike<number>): number {
    return sigmoid(this.margin(x));
  }

  isAttack(x: ArrayLike<number>): boolean {
    return this.predictProba(x) >= this.threshold;
  }
}

export function sigmoid(z: number): number {
  return 1 / (1 + Math.exp(-z));
}

export function validateModel(json: ModelJSON): void {
  if (!Array.isArray(json.features) || json.features.length === 0) {
    throw new Error("model: missing feature list");
  }
  if (!Array.isArray(json.trees) || json.trees.length === 0) {
    throw new Error("model: no trees");
  }
  json.trees.forEach((tree, k) => {
    const n = tree.f.length;
    if (tree.t.length !== n || tree.l.length !== n || tree.r.length !== n) {
      throw new Error(`model: tree ${k} has ragged arrays`);
    }
    for (let i = 0; i < n; i++) {
      const isLeaf = tree.l[i] === -1;
      if (isLeaf) continue;
      if (tree.f[i] < 0 || tree.f[i] >= json.features.length) {
        throw new Error(`model: tree ${k} node ${i} uses unknown feature ${tree.f[i]}`);
      }
      if (tree.l[i] <= i || tree.r[i] <= i || tree.l[i] >= n || tree.r[i] >= n) {
        throw new Error(`model: tree ${k} node ${i} has an invalid child`);
      }
    }
  });
}
